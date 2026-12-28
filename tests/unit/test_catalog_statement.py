"""The catalog statement.

- ``chutes_sandboxes.trust.catalog``: the statement's checks, in the API's order, and the
  client's trust inputs (the built-in ``vms`` key, or the caller's variables);
- ``catalog.served_sets``: ``GET /v1/sets`` verified over its raw bytes before they are parsed,
  and the highest sequence remembered per origin;
- ``catalog/statement.py``: keygen, payload, assemble, sign and verify.

Every key here is a throwaway made by the test.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import logging
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from chutes_sandboxes import catalog
from chutes_sandboxes.canonical import canonical_bytes
from chutes_sandboxes.client import ApiError, SandboxClient
from chutes_sandboxes.errors import ChutesPlatformFault
from chutes_sandboxes.trust import catalog as tc
from tests.conftest import REPO_ROOT
from tests.fakes.fake_api import PASSWORD

pytestmark = pytest.mark.anyio

TASK_LIST_PATH = REPO_ROOT / "catalog/sets.json"
TASK_LIST = TASK_LIST_PATH.read_bytes()
DEV = "https://sandbox.chutes.ai"
FAKE = "https://sandbox.test"
NOW = 1_800_000_000
DAY = 86400
COMMITTED_DEV_KEY = REPO_ROOT / "src/chutes_sandboxes/trust/publishers/sandbox-dev.pem"
# Client 0.3.10: the site catalog publisher key (the site's catalog-publisher.pub, byte copy).
COMMITTED_VMS_KEY = REPO_ROOT / "src/chutes_sandboxes/trust/publishers/vms.pem"
VMS = "https://vms.chutes.ai"
# The real lookup (tests/conftest.py points every test's client at a cache of its own).
USER_CACHE_DIR = catalog.user_cache_dir


def _load_tool():
    spec = importlib.util.spec_from_file_location("statement", REPO_ROOT / "catalog/statement.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


statement = _load_tool()


def _p256():
    return ec.generate_private_key(ec.SECP256R1())


def _pem(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _sign(key, data: bytes) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return key.sign(data)


def _payload(**changes) -> dict:
    payload = tc.build_payload(
        TASK_LIST,
        environment="vms",
        audience=VMS,
        sequence=3,
        issued_at=NOW - 100,
        expires_at=NOW - 100 + 90 * DAY,
    )
    payload.update(changes)
    return payload


def _envelope(key, payload: dict | bytes) -> bytes:
    data = payload if isinstance(payload, bytes) else canonical_bytes(payload)
    return tc.envelope_bytes(data, _sign(key, data))


def _verify(envelope: bytes, key, task_list: bytes = TASK_LIST) -> tc.VerifiedStatement:
    return tc.verify_statement(
        envelope, task_list, key_pem=_pem(key), environment="vms", audience=VMS, now=NOW
    )


# ----------------------------------------------------------------------------- the statement


@pytest.mark.parametrize(
    "make",
    [
        _p256,
        ed25519.Ed25519PrivateKey.generate,
        lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
    ],
    ids=["ecdsa-p256", "ed25519", "rsa"],
)
def test_a_statement_verifies_under_each_publisher_key_type(make) -> None:
    key = make()
    envelope = _envelope(key, _payload())
    verified = _verify(envelope, key)
    assert verified.sequence == 3 and verified.environment == "vms"
    assert verified.audience == VMS
    assert verified.sha256 == hashlib.sha256(envelope).hexdigest()
    assert verified.task_list_sha256 == hashlib.sha256(TASK_LIST).hexdigest()
    assert verified.task_list == json.loads(TASK_LIST)


def test_the_payload_derives_the_files_sets_in_order_and_its_task_list_block() -> None:
    doc = json.loads(TASK_LIST)
    payload = _payload()
    assert set(payload) == tc.STATEMENT_KEYS
    assert payload["sets"] == [
        {
            "excluded": len(item["excluded_tasks"]),
            "grading_mode": item["grading"]["mode"],
            "harness": item["harness"],
            "set_id": item["set_id"],
            "tasks": len(item["tasks"]),
        }
        for item in doc["sets"]
    ]
    assert payload["task_list"] == {
        "bytes": len(TASK_LIST),
        "reviewed_at": doc["reviewed_at"],
        "schema": "chutes.sandbox-task-list.v1",
        "sha256": hashlib.sha256(TASK_LIST).hexdigest(),
        "source_commit": doc["source_commit"],
    }
    assert not tc.payload_bytes(payload).endswith(b"\n")


def test_a_tampered_payload_fails() -> None:
    """One changed byte of the signed payload (sequence 3 -> 4), the signature kept."""
    key = _p256()
    outer = json.loads(_envelope(key, _payload()))
    raw = base64.b64decode(outer["payload"])
    assert raw.count(b'"sequence":3') == 1
    outer["payload"] = base64.b64encode(raw.replace(b'"sequence":3', b'"sequence":4')).decode()
    with pytest.raises(tc.StatementError, match="signature does not verify"):
        _verify(canonical_bytes(outer), key)


def test_another_publishers_statement_fails() -> None:
    with pytest.raises(tc.StatementError, match="signature does not verify"):
        _verify(_envelope(_p256(), _payload()), _p256())


def test_a_publisher_key_of_another_curve_is_refused() -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    with pytest.raises(tc.StatementError, match="not ECDSA P-256, Ed25519 or RSA"):
        _verify(_envelope(key, _payload()), key)


def _set_tasks_plus_one(payload: dict) -> dict:
    payload["sets"] = copy.deepcopy(payload["sets"])
    payload["sets"][0]["tasks"] += 1
    return payload


def _block(**changes):
    def mutate(payload: dict) -> dict:
        payload["task_list"] = {**payload["task_list"], **changes}
        return payload

    return mutate


MUTATIONS = {
    "schema": (
        lambda p: canonical_bytes({**p, "schema": "chutes.connection-trust-catalog.v1"}),
        "is not chutes.sandbox-task-list-statement.v1",
    ),
    "not canonical": (lambda p: json.dumps(p, indent=1).encode(), "not canonical"),
    "a float": (lambda p: json.dumps({**p, "issued_at": NOW - 100.0}).encode(), "not canonical"),
    "an extra key": (lambda p: canonical_bytes({**p, "note": "x"}), "payload keys"),
    "environment": (lambda p: canonical_bytes({**p, "environment": "sandbox-dev"}), "environment"),
    "audience": (
        lambda p: canonical_bytes({**p, "audience": DEV}),
        "not for audience",
    ),
    "expired": (
        lambda p: canonical_bytes({**p, "issued_at": NOW - 90 * DAY, "expires_at": NOW}),
        "has expired",
    ),
    "not yet valid": (
        lambda p: canonical_bytes({**p, "issued_at": NOW + 10, "expires_at": NOW + 100}),
        "not yet valid",
    ),
    "over 90 days": (
        lambda p: canonical_bytes({**p, "expires_at": p["issued_at"] + 90 * DAY + 1}),
        "within 90 days",
    ),
    "no lifetime": (
        lambda p: canonical_bytes({**p, "expires_at": p["issued_at"]}),
        "within 90 days",
    ),
    "sequence 0": (lambda p: canonical_bytes({**p, "sequence": 0}), "sequence"),
    "sequence true": (lambda p: canonical_bytes({**p, "sequence": True}), "sequence"),
    "file sha256": (lambda p: canonical_bytes(_block(sha256="0" * 64)(p)), "sha256 or bytes"),
    "file bytes": (
        lambda p: canonical_bytes(_block(bytes=len(TASK_LIST) + 1)(p)),
        "sha256 or bytes",
    ),
    "reviewed_at": (
        lambda p: canonical_bytes(_block(reviewed_at="2026-01-01T00:00:00Z")(p)),
        "reviewed_at, schema or source_commit",
    ),
    "sets": (lambda p: canonical_bytes(_set_tasks_plus_one(p)), "sets are not"),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_each_statement_rule_refuses_its_mutation(name: str) -> None:
    """Each payload is signed by the trusted key; the rule it breaks refuses it."""
    mutate, message = MUTATIONS[name]
    key = _p256()
    with pytest.raises(tc.StatementError, match=message):
        _verify(_envelope(key, mutate(_payload())), key)


@pytest.mark.parametrize(
    ("envelope", "message"),
    [
        (b"not json", "not JSON"),
        (b'{"payload": "", "signature": "", "x": ""}', r"not \{payload, signature\}"),
        (b'{"payload": "*", "signature": ""}', "payload is not base64"),
        (
            canonical_bytes(
                {
                    "payload": base64.b64encode(b"x" * (2 * 1024 * 1024 + 1)).decode(),
                    "signature": "",
                }
            ),
            "exceeds 2 MiB",
        ),
    ],
    ids=["not-json", "extra-key", "not-base64", "over-2-mib"],
)
def test_the_envelope_is_closed_and_bounded(envelope: bytes, message: str) -> None:
    with pytest.raises(tc.StatementError, match=message):
        _verify(envelope, _p256())


def test_the_task_list_is_checked_before_the_sequence_as_the_api_does() -> None:
    """The API checks the task list and its sets, then the sequence's range: a statement that
    breaks both is refused for its task list by either verifier."""
    key = _p256()
    payload = _block(sha256="0" * 64)(_payload(sequence=0))
    with pytest.raises(tc.StatementError, match="sha256 or bytes"):
        _verify(_envelope(key, payload), key)
    with pytest.raises(tc.StatementError, match="sets are not"):
        _verify(_envelope(key, _set_tasks_plus_one(_payload(sequence=0))), key)


def test_a_task_list_whose_bytes_differ_from_the_signed_ones_fails() -> None:
    """The same JSON in other bytes (a re-serialisation) is not the signed task list."""
    key = _p256()
    other = json.dumps(json.loads(TASK_LIST), indent=1).encode()
    assert json.loads(other) == json.loads(TASK_LIST) and other != TASK_LIST
    with pytest.raises(tc.StatementError, match="sha256 or bytes"):
        _verify(_envelope(key, _payload()), key, task_list=other)


# ------------------------------------------------------------------------ the trust inputs


def _no_trust_variables(monkeypatch) -> None:
    for name in (tc.KEY_ENV, tc.ENVIRONMENT_ENV, tc.AUDIENCE_ENV):
        monkeypatch.delenv(name, raising=False)


def test_the_dev_stack_has_no_built_in_publisher_key() -> None:
    """Client 0.8.0: the retired development stack's publisher key is not in the package."""
    assert not COMMITTED_DEV_KEY.exists()
    assert tc.builtin_key("sandbox-dev") is None
    for path in COMMITTED_DEV_KEY.parent.iterdir():
        assert b"PRIVATE" not in path.read_bytes(), path


def test_the_dev_origin_has_no_built_in_trust(monkeypatch) -> None:
    _no_trust_variables(monkeypatch)
    with pytest.raises(tc.StatementError, match=f"no catalog environment is known for {DEV}"):
        tc.catalog_trust("HTTPS://Sandbox.Chutes.AI:443/")


def test_the_committed_vms_publisher_key_is_the_sites_built_in_for_vms() -> None:
    """Client 0.3.10: the vms stack's built-in publisher key is the site catalog publisher key,
    ``catalog-publisher.pub`` (file sha256 ``58e4b109…``), a public P-256 key; it is not the
    development key."""
    pem = COMMITTED_VMS_KEY.read_bytes()
    assert hashlib.sha256(pem).hexdigest() == (
        "58e4b109b5028d32aebe6c827c4b94c21523aad0e2b8922061bfc568a974afbd"
    )
    key = serialization.load_pem_public_key(pem)
    assert isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
    assert tc.builtin_key("vms") == pem


@pytest.mark.parametrize(
    "url",
    [VMS, "https://VMS.chutes.ai:443/", "https://vms.chutes.ai/api/sandbox"],
    ids=["origin", "default-port", "path-prefix"],
)
def test_the_vms_origin_takes_the_built_in_vms_key(monkeypatch, url) -> None:
    """The client on vms (``CHUTES_SANDBOX_URL=https://vms.chutes.ai/api/sandbox``) checks the
    catalog statement for the origin ``https://vms.chutes.ai`` under the built-in vms key, with no
    variable set."""
    _no_trust_variables(monkeypatch)
    trust = tc.catalog_trust(url)
    assert (trust.environment, trust.audience) == ("vms", VMS)
    assert trust.key_pem == COMMITTED_VMS_KEY.read_bytes()
    assert trust.key_source == "built-in vms"


def test_a_vms_statement_signed_by_another_key_fails_under_the_built_in_vms_key(monkeypatch):
    """A statement for the vms stack signed by any key but the site's (here a development
    stand-in) does not verify under the built-in vms trust."""
    _no_trust_variables(monkeypatch)
    trust = tc.catalog_trust("https://vms.chutes.ai/api/sandbox")
    other = _p256()
    envelope = _envelope(other, _payload(environment="vms", audience=VMS))
    with pytest.raises(tc.StatementError, match="signature"):
        tc.verify_statement(
            envelope,
            TASK_LIST,
            key_pem=trust.key_pem,
            environment=trust.environment,
            audience=trust.audience,
            now=NOW,
        )
    # The same statement verifies under its own key: only the key differs.
    tc.verify_statement(
        envelope, TASK_LIST, key_pem=_pem(other), environment="vms", audience=VMS, now=NOW
    )


def test_without_a_known_environment_the_trust_is_refused(monkeypatch) -> None:
    _no_trust_variables(monkeypatch)
    with pytest.raises(
        tc.StatementError, match="no catalog environment is known for https://10.0.0.1:8443"
    ):
        tc.catalog_trust("https://10.0.0.1:8443")


def test_a_mistyped_host_is_pointed_at_the_address_variable(monkeypatch) -> None:
    _no_trust_variables(monkeypatch)
    with pytest.raises(tc.StatementError) as info:
        tc.catalog_trust("https://vm.chutes.ai/api/sandbox")
    assert "correct CHUTES_SANDBOX_URL (this client knows https://vms.chutes.ai)" in str(info.value)


@pytest.mark.parametrize(
    "address",
    ["vsbx1.canary", "https://vsbx1.canary/", "user:canary@site.test", "https://a:canary"],
)
def test_an_address_that_is_none_is_refused_without_its_value(monkeypatch, address) -> None:
    _no_trust_variables(monkeypatch)
    with pytest.raises(tc.StatementError, match="CHUTES_SANDBOX_URL") as info:
        tc.catalog_trust(address)
    assert "canary" not in str(info.value)


def test_an_environment_without_a_built_in_key_is_refused(monkeypatch) -> None:
    """Every environment carries a built-in key from client 0.3.10; one without (simulated by
    removing vms's row) is refused, naming the variable that supplies the key."""
    from chutes_sandboxes.trust import roots

    _no_trust_variables(monkeypatch)
    monkeypatch.delitem(roots.PUBLISHER_FILES, "vms")
    with pytest.raises(
        tc.StatementError, match="no catalog publisher key is built in for environment vms"
    ):
        tc.catalog_trust(VMS)


def test_the_built_in_vms_key_is_never_trusted_for_another_origin(monkeypatch) -> None:
    """Client 0.3.10: the vms key, now built in, speaks for ``https://vms.chutes.ai`` only."""
    _no_trust_variables(monkeypatch)
    for url, environ in (
        (DEV, {tc.ENVIRONMENT_ENV: "vms"}),
        ("https://10.0.0.1:8443", {tc.ENVIRONMENT_ENV: "vms"}),
        (
            "https://vms.chutes.ai/api/sandbox",
            {tc.ENVIRONMENT_ENV: "vms", tc.AUDIENCE_ENV: "https://other.example"},
        ),
    ):
        with pytest.raises(
            tc.StatementError, match=f"the built-in vms catalog key is for {VMS} only"
        ):
            tc.catalog_trust(url, environ)


def test_the_vms_stack_by_another_origin_names_its_audience(monkeypatch) -> None:
    """The vms stack reached by its API's own origin: the audience names the stack, whose
    built-in key then applies."""
    _no_trust_variables(monkeypatch)
    trust = tc.catalog_trust("https://10.0.0.1:8443", {tc.AUDIENCE_ENV: VMS})
    assert (trust.environment, trust.audience, trust.key_source) == ("vms", VMS, "built-in vms")


def test_the_variables_replace_the_built_in_trust(tmp_path) -> None:
    key = tmp_path / "publisher.pem"
    key.write_bytes(_pem(_p256()))
    environ = {
        tc.KEY_ENV: str(key),
        tc.ENVIRONMENT_ENV: "vms",
        tc.AUDIENCE_ENV: "https://VMS.example:8443",
    }
    trust = tc.catalog_trust("https://10.0.0.1", environ)
    assert (trust.environment, trust.audience) == ("vms", "https://vms.example:8443")
    assert trust.key_pem == key.read_bytes() and trust.key_source == tc.KEY_ENV
    with pytest.raises(tc.StatementError, match=f"{tc.ENVIRONMENT_ENV} must be"):
        tc.catalog_trust("https://10.0.0.1", {**environ, tc.ENVIRONMENT_ENV: "prod"})
    with pytest.raises(tc.StatementError, match=f"^{tc.KEY_ENV} cannot be read"):
        tc.catalog_trust("https://10.0.0.1", {**environ, tc.KEY_ENV: str(tmp_path / "none")})


# ---------------------------------------------------------------------- served_sets (client)


def _client(fake_stack, base: str = FAKE) -> SandboxClient:
    return SandboxClient(
        base, environ={"CHUTES_SANDBOX_TOKEN": PASSWORD}, transport=fake_stack.transport()
    )


def _remembered(cache: Path) -> dict:
    return json.loads(cache.joinpath(*catalog.SEQUENCE_PATH).read_text())


async def test_served_sets_verifies_the_statement_and_caches_its_sha_and_sequence(
    fake_stack, _catalog_publisher
) -> None:
    fake_stack.catalog_sequence = 7
    fake_stack.statement_body = fake_stack.catalog_statement(FAKE)
    client = _client(fake_stack)
    served = await catalog.served_catalog(client)
    assert served.document == fake_stack.task_list
    assert served.statement_sha256 == hashlib.sha256(fake_stack.statement_body).hexdigest()
    assert (served.sequence, served.environment, served.audience) == (7, "vms", FAKE)
    assert [r["route"] for r in fake_stack.requests] == ["/v1/sets", "/v1/sets/statement"]
    assert await catalog.served_sets(client) is served.document
    assert len(fake_stack.requests) == 2  # once per process and API URL
    assert _remembered(_catalog_publisher) == {
        "origins": {FAKE: 7},
        "schema": "chutes.sandbox-catalog-sequence.v1",
    }
    await client.aclose()


async def test_a_reply_whose_raw_bytes_differ_from_a_reserialisation_fails(fake_stack) -> None:
    """The statement signs the bytes the sandbox API renders; a reply that parses to the same JSON
    in other bytes is refused as ``catalog_unsigned`` and nothing is cached."""
    fake_stack.statement_body = fake_stack.catalog_statement(FAKE)
    fake_stack.sets_body = json.dumps(fake_stack.task_list, indent=2).encode()
    assert json.loads(fake_stack.sets_body) == json.loads(fake_stack.task_list_bytes())
    client = _client(fake_stack)
    with pytest.raises(catalog.CatalogUnsigned) as info:
        await catalog.served_sets(client)
    assert isinstance(info.value, ChutesPlatformFault) and info.value.retryable
    assert info.value.error_code == "catalog_unsigned"
    assert "sha256 or bytes" in info.value.message
    fake_stack.sets_body = None
    assert await catalog.served_sets(client) == fake_stack.task_list
    await client.aclose()


async def test_a_lower_sequence_after_a_higher_one_fails(fake_stack, _catalog_publisher) -> None:
    """The highest sequence accepted per origin is remembered; a lower one for that
    origin fails ``catalog_unsigned`` (a new process: the per-process cache is forgotten)."""
    client = _client(fake_stack)
    fake_stack.catalog_sequence = 5
    assert (await catalog.served_catalog(client)).sequence == 5
    catalog.forget_served_sets()
    fake_stack.catalog_sequence = 4
    with pytest.raises(catalog.CatalogUnsigned) as info:
        await catalog.served_sets(client)
    assert info.value.error_code == "catalog_unsigned"
    assert info.value.message == (
        f"catalog statement sequence 4 for {FAKE} is older than the accepted 5"
    )
    assert _remembered(_catalog_publisher)["origins"] == {FAKE: 5}
    # Another origin keeps its own floor.
    other = _client(fake_stack, "https://other.test")
    assert (await catalog.served_catalog(other)).sequence == 4
    for sequence in (6, 6):  # a higher one moves the floor; the same one is accepted again
        catalog.forget_served_sets()
        fake_stack.catalog_sequence = sequence
        assert (await catalog.served_catalog(client)).sequence == sequence
    assert _remembered(_catalog_publisher)["origins"] == {FAKE: 6, "https://other.test": 4}
    await client.aclose()
    await other.aclose()


async def test_a_statement_for_another_audience_or_publisher_fails(fake_stack) -> None:
    client = _client(fake_stack)
    fake_stack.catalog_audience = VMS
    with pytest.raises(catalog.CatalogUnsigned, match=f"not for audience {FAKE}"):
        await catalog.served_sets(client)
    fake_stack.catalog_audience = None
    other = _p256()
    payload = tc.payload_bytes(
        tc.build_payload(
            fake_stack.task_list_bytes(),
            environment="vms",
            audience=FAKE,
            sequence=1,
            issued_at=NOW - 100,
            expires_at=NOW + DAY,
        )
    )
    fake_stack.statement_body = tc.envelope_bytes(payload, _sign(other, payload))
    with pytest.raises(catalog.CatalogUnsigned, match="signature does not verify"):
        await catalog.served_sets(client, now=NOW)
    await client.aclose()


async def test_an_api_without_a_statement_is_catalog_unsigned(fake_stack) -> None:
    client = _client(fake_stack)
    fake_stack.faults.status_once[("GET", "/v1/sets/statement")] = [(404, "not_found", False, {})]
    with pytest.raises(catalog.CatalogUnsigned, match="serves no catalog statement"):
        await catalog.served_sets(client)
    # Any other failed read stays the client's error (the adapters' pre-start fault).
    fake_stack.faults.status_once[("GET", "/v1/sets/statement")] = [
        (500, "internal_error", False, {})
    ] * 5
    with pytest.raises(ApiError):
        await catalog.served_sets(client)
    await client.aclose()


async def test_without_trust_inputs_nothing_is_sent(fake_stack, monkeypatch) -> None:
    _no_trust_variables(monkeypatch)
    client = _client(fake_stack)
    with pytest.raises(catalog.CatalogUnsigned, match="no catalog environment is known"):
        await catalog.served_sets(client)
    assert fake_stack.requests == []
    await client.aclose()


async def test_an_unreadable_sequence_file_is_ignored_with_a_warning(
    fake_stack, _catalog_publisher, caplog
) -> None:
    path = _catalog_publisher.joinpath(*catalog.SEQUENCE_PATH)
    path.mkdir(parents=True)  # a directory: it can be neither read nor replaced
    client = _client(fake_stack)
    with caplog.at_level(logging.WARNING, logger="chutes_sandboxes.catalog"):
        assert await catalog.served_sets(client) == fake_stack.task_list
    assert "cannot be read" in caplog.text
    path.rmdir()
    path.write_text("not a sequence file")
    caplog.clear()
    catalog.forget_served_sets()
    with caplog.at_level(logging.WARNING, logger="chutes_sandboxes.catalog"):
        assert await catalog.served_sets(client) == fake_stack.task_list
    assert "is not a sequence file; it is replaced" in caplog.text
    assert _remembered(_catalog_publisher)["origins"] == {FAKE: 1}
    await client.aclose()


async def test_no_user_cache_directory_skips_the_check_with_a_warning(
    fake_stack, monkeypatch, caplog
) -> None:
    monkeypatch.setattr(catalog, "user_cache_dir", lambda environ=None: None)
    client = _client(fake_stack)
    with caplog.at_level(logging.WARNING, logger="chutes_sandboxes.catalog"):
        assert await catalog.served_sets(client) == fake_stack.task_list
    assert "no user cache directory" in caplog.text
    await client.aclose()


def test_the_user_cache_directory_follows_xdg(monkeypatch) -> None:
    monkeypatch.setattr("sys.platform", "linux")
    home = Path.home()
    assert USER_CACHE_DIR({"XDG_CACHE_HOME": "/x/cache"}) == Path("/x/cache")
    assert USER_CACHE_DIR({"XDG_CACHE_HOME": "relative"}) == home / ".cache"
    assert USER_CACHE_DIR({}) == home / ".cache"


# ------------------------------------------------------------------- the tool (statement.py)


def _run_tool(capsys, *argv: str) -> tuple[int, str, str]:
    code = statement.main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def _statement_args(environment: str = "vms", audience: str = VMS) -> list[str]:
    return ["--file", str(TASK_LIST_PATH), "--environment", environment, "--audience", audience]


def test_keygen_writes_a_0600_private_key_outside_any_git_work_tree(tmp_path, capsys) -> None:
    private, public = tmp_path / "custody/dev.private.pem", tmp_path / "dev.pem"
    private.parent.mkdir()
    code, out, _ = _run_tool(
        capsys, "keygen", "--private-out", str(private), "--public-out", str(public)
    )
    assert code == 0
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1)
    assert _pem(key) == public.read_bytes()
    assert f"spki sha256 {tc.spki_sha256(public.read_bytes())}" in out
    assert "PRIVATE" not in out and b"PRIVATE" not in public.read_bytes()
    # Create-only, and never inside a git work tree.
    code, _, err = _run_tool(
        capsys, "keygen", "--private-out", str(private), "--public-out", str(tmp_path / "b.pem")
    )
    assert code == 1 and "exists (create-only)" in err
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    code, _, err = _run_tool(
        capsys,
        "keygen",
        "--private-out",
        str(repo / "k.pem"),
        "--public-out",
        str(tmp_path / "c.pem"),
    )
    assert code == 1 and "inside the git work tree" in err
    assert not (repo / "k.pem").exists() and not (tmp_path / "c.pem").exists()


def test_payload_writes_the_exact_bytes_and_the_signing_request(tmp_path, capsys) -> None:
    out, request = tmp_path / "sets.statement.payload.json", tmp_path / "request.txt"
    code, _, err = _run_tool(
        capsys,
        "payload",
        *_statement_args("vms", "https://vms.chutes.ai"),
        "--sequence",
        "3",
        "--issued-at",
        str(NOW),
        "--lifetime-days",
        "90",
        "--out",
        str(out),
        "--request-out",
        str(request),
    )
    assert code == 0, err
    expected = tc.payload_bytes(
        tc.build_payload(
            TASK_LIST,
            environment="vms",
            audience="https://vms.chutes.ai",
            sequence=3,
            issued_at=NOW,
            expires_at=NOW + 90 * DAY,
        )
    )
    assert out.read_bytes() == expected
    lines = dict(line.split(" ", 1) for line in request.read_text().splitlines())
    assert lines["payload_sha256"] == hashlib.sha256(expected).hexdigest()
    assert lines["file_sha256"] == hashlib.sha256(TASK_LIST).hexdigest()
    assert lines["sequence"] == "3"
    assert lines["issued_at"].startswith(f"{NOW} (")
    assert lines["expires_at"].startswith(f"{NOW + 90 * DAY} (")


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["--audience", "http://sandbox.chutes.ai"], "must be an origin"),
        (["--lifetime-days", "91"], "--lifetime-days must be from 1 to 90"),
        (["--sequence", "0"], "sequence must be an integer"),
    ],
)
def test_payload_refuses_a_bad_request(tmp_path, capsys, extra, message) -> None:
    values = {"--audience": VMS, "--sequence": "1", "--lifetime-days": "90"}
    values.update(dict(zip(extra[::2], extra[1::2], strict=True)))
    argv = ["payload", "--file", str(TASK_LIST_PATH), "--environment", "vms"]
    for flag, value in values.items():
        argv += [flag, value]
    argv += ["--out", str(tmp_path / "p"), "--request-out", str(tmp_path / "r")]
    code, _, err = _run_tool(capsys, *argv)
    assert code == 1 and message in err
    assert not (tmp_path / "p").exists()


def _payload_argv(out: Path, request: Path) -> list[str]:
    return [
        "payload",
        *_statement_args(),
        "--sequence",
        "1",
        "--lifetime-days",
        "90",
        "--out",
        str(out),
        "--request-out",
        str(request),
    ]


def test_payload_writes_nothing_when_an_output_exists_or_is_named_twice(tmp_path, capsys):
    """Create-only for both outputs: a refusal leaves no payload file behind, so a rerun with
    the request path fixed is not refused for its own leftover."""
    out, request = tmp_path / "payload.json", tmp_path / "request.txt"
    request.write_text("kept")
    code, _, err = _run_tool(capsys, *_payload_argv(out, request))
    assert code == 1 and f"{request} exists (create-only)" in err
    assert not out.exists() and request.read_text() == "kept"
    code, _, err = _run_tool(capsys, *_payload_argv(out, out))
    assert code == 1 and "named twice" in err and not out.exists()
    request.unlink()
    code, _, err = _run_tool(capsys, *_payload_argv(out, request))
    assert code == 0, err
    assert out.exists() and request.exists()


def _unknown_algorithm_key() -> bytes:
    """A PKCS#8 private key PEM whose algorithm OID (1.2.3.4) no library knows."""
    info = b"\x02\x01\x00" + b"\x30\x05\x06\x03\x2a\x03\x04" + b"\x04\x02\x04\x00"
    der = b"\x30" + bytes([len(info)]) + info
    # The header in two parts: the same bytes, never a key block in this file's own text.
    begin = b"-----BEGIN " + b"PRIVATE KEY-----\n"
    return begin + base64.encodebytes(der) + b"-----END PRIVATE KEY-----\n"


def test_sign_refuses_a_key_of_an_unknown_algorithm(tmp_path, capsys) -> None:
    key = tmp_path / "unknown.private.pem"
    key.write_bytes(_unknown_algorithm_key())
    out = tmp_path / "sets.statement.json"
    argv = ["sign", *_statement_args(), "--key", str(key), "--sequence", "1"]
    code, printed, err = _run_tool(capsys, *argv, "--lifetime-days", "90", "--out", str(out))
    assert code == 1 and "not an unencrypted PEM private key of a supported algorithm" in err
    assert "PRIVATE" not in printed + err and not out.exists()


def test_assemble_verifies_the_returned_signature_before_it_writes(tmp_path, capsys) -> None:
    """The signing operation returns base64 text (``cosign sign-blob --output-signature``);
    ``assemble`` writes the envelope only when it verifies."""
    key = _p256()
    publisher = tmp_path / "publisher.pem"
    publisher.write_bytes(_pem(key))
    payload = tmp_path / "payload.json"
    payload.write_bytes(tc.payload_bytes(_payload()))
    good, bad = tmp_path / "good.sig", tmp_path / "bad.sig"
    good.write_bytes(base64.b64encode(_sign(key, payload.read_bytes())) + b"\n")
    bad.write_bytes(base64.b64encode(_sign(_p256(), payload.read_bytes())) + b"\n")

    def assemble(signature: Path, out: Path) -> tuple[int, str, str]:
        return _run_tool(
            capsys,
            "assemble",
            *_statement_args(),
            "--payload",
            str(payload),
            "--signature",
            str(signature),
            "--key",
            str(publisher),
            "--now",
            str(NOW),
            "--out",
            str(out),
        )

    code, _, err = assemble(bad, tmp_path / "bad.json")
    assert code == 1 and "signature does not verify" in err
    assert not (tmp_path / "bad.json").exists()
    code, out, _ = assemble(good, tmp_path / "sets.statement.json")
    envelope = (tmp_path / "sets.statement.json").read_bytes()
    assert code == 0 and f"sha256 {hashlib.sha256(envelope).hexdigest()} sequence 3" in out
    assert _verify(envelope, key).sequence == 3


def test_sign_then_verify_prints_the_check_line(tmp_path, capsys) -> None:
    private, public = tmp_path / "custody/k.private.pem", tmp_path / "k.pem"
    private.parent.mkdir()
    keygen = ["keygen", "--private-out", str(private), "--public-out", str(public)]
    assert statement.main(keygen) == 0
    out = tmp_path / "sets.statement.json"
    sign = ["sign", *_statement_args(), "--key", str(private), "--sequence", "2"]
    sign += ["--lifetime-days", "90", "--out"]
    code, _, err = _run_tool(
        capsys, *sign, str(tmp_path / "x.json"), "--public-key", str(COMMITTED_VMS_KEY)
    )
    assert code == 1 and "not the private half of --public-key" in err
    assert not (tmp_path / "x.json").exists()
    code, printed, err = _run_tool(capsys, *sign, str(out), "--public-key", str(public))
    assert code == 0, err
    verify = ["verify", "--statement", str(out), "--key", str(public)]
    code, printed, _ = _run_tool(capsys, *verify, *_statement_args())
    envelope = out.read_bytes()
    assert code == 0
    assert printed == (
        f"ok {hashlib.sha256(TASK_LIST).hexdigest()} {hashlib.sha256(envelope).hexdigest()} 2\n"
    )
    # Another task list (one task fewer) is refused.
    other = json.loads(TASK_LIST)
    other["sets"][0]["tasks"].pop()
    changed = tmp_path / "sets.json"
    changed.write_text(json.dumps(other, indent=2) + "\n")
    argv = [*verify, "--file", str(changed), "--environment", "vms", "--audience", VMS]
    code, _, err = _run_tool(capsys, *argv)
    assert code == 1 and "sha256 or bytes" in err


# ---------------------------------------------- a list of Harbor sets (the vms list's shape)


def _harbor_list() -> dict:
    """The committed list's Harbor sets, which pass the client's checks."""
    doc = json.loads(TASK_LIST)
    doc["sets"] = [item for item in doc["sets"] if item["harness"] == "harbor"]
    catalog.validate_catalog(doc)
    return doc


def _file_form(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2) + "\n").encode()


def test_a_list_of_harbor_sets_signs_and_verifies() -> None:
    task_list = _file_form(_harbor_list())
    key = _p256()
    payload = tc.build_payload(
        task_list,
        environment="vms",
        audience=VMS,
        sequence=3,
        issued_at=NOW - 100,
        expires_at=NOW - 100 + 90 * DAY,
    )
    assert [item["harness"] for item in payload["sets"]] == ["harbor", "harbor"]
    envelope = _envelope(key, payload)
    verified = _verify(envelope, key, task_list)
    assert verified.task_list == json.loads(task_list)
    assert verified.task_list_sha256 == hashlib.sha256(task_list).hexdigest()


def test_the_tool_signs_and_verifies_a_list_of_harbor_sets(tmp_path, capsys) -> None:
    private, public = tmp_path / "custody/k.private.pem", tmp_path / "k.pem"
    private.parent.mkdir()
    keygen = ["keygen", "--private-out", str(private), "--public-out", str(public)]
    assert statement.main(keygen) == 0
    task_list = _file_form(_harbor_list())
    path = tmp_path / "sets.json"
    path.write_bytes(task_list)
    args = ["--file", str(path), "--environment", "vms", "--audience", VMS]
    out = tmp_path / "sets.statement.json"
    sign = ["sign", *args, "--key", str(private), "--sequence", "2", "--lifetime-days", "90"]
    code, _, err = _run_tool(capsys, *sign, "--out", str(out), "--public-key", str(public))
    assert code == 0, err
    code, printed, err = _run_tool(
        capsys, "verify", "--statement", str(out), "--key", str(public), *args
    )
    assert code == 0, err
    envelope = out.read_bytes()
    assert printed == (
        f"ok {hashlib.sha256(task_list).hexdigest()} {hashlib.sha256(envelope).hexdigest()} 2\n"
    )


async def test_served_sets_verifies_a_list_of_harbor_sets(fake_stack) -> None:
    fake_stack.task_list = _harbor_list()
    fake_stack.statement_body = fake_stack.catalog_statement(FAKE)
    client = _client(fake_stack)
    served = await catalog.served_catalog(client)
    assert served.document == fake_stack.task_list
    await client.aclose()


# ------------------------------------------------------------------------- the vector

# A statement made by ``statement.py sign`` for the vms environment and audience with a throwaway
# key whose private half was deleted at once: a task list of two sets (file order is not sorted
# order), the publisher's public key, the envelope, and ``vector.json`` (the trust inputs, a
# ``now`` within the window, the digests and the check line). The client's derivation is checked
# against these fixed bytes here; no other repository holds a copy of them.
VECTOR = REPO_ROOT / "tests/fixtures/catalog_statement"


def test_the_shared_vector_verifies_and_its_payload_is_the_clients_derivation(capsys) -> None:
    vector = json.loads((VECTOR / "vector.json").read_text())
    assert (vector["environment"], vector["audience"]) == ("vms", VMS)
    task_list = (VECTOR / "sets.json").read_bytes()
    envelope = (VECTOR / "sets.statement.json").read_bytes()
    pem = (VECTOR / "publisher.pem").read_bytes()
    assert b"PRIVATE" not in pem and tc.spki_sha256(pem) == vector["publisher_spki_sha256"]
    verified = tc.verify_statement(
        envelope,
        task_list,
        key_pem=pem,
        environment=vector["environment"],
        audience=vector["audience"],
        now=vector["now"],
    )
    assert (verified.sequence, verified.sha256) == (vector["sequence"], vector["statement_sha256"])
    assert verified.task_list_sha256 == vector["file_sha256"]
    # The signed bytes are exactly the client's derivation from the task list.
    signed = base64.b64decode(json.loads(envelope)["payload"])
    assert hashlib.sha256(signed).hexdigest() == vector["payload_sha256"]
    derived = tc.build_payload(
        task_list,
        environment=vector["environment"],
        audience=vector["audience"],
        sequence=vector["sequence"],
        issued_at=vector["issued_at"],
        expires_at=vector["expires_at"],
    )
    assert tc.payload_bytes(derived) == signed
    assert [s["set_id"] for s in derived["sets"]] == ["vector-harbor", "vector-shared"]
    assert derived["sets"][0]["excluded"] == 1 and derived["sets"][0]["tasks"] == 2
    code, printed, _ = _run_tool(
        capsys,
        "verify",
        "--statement",
        str(VECTOR / "sets.statement.json"),
        "--key",
        str(VECTOR / "publisher.pem"),
        "--file",
        str(VECTOR / "sets.json"),
        "--environment",
        vector["environment"],
        "--audience",
        vector["audience"],
        "--now",
        str(vector["now"]),
    )
    assert (code, printed) == (0, vector["check_line"] + "\n")
    with pytest.raises(tc.StatementError, match="has expired"):
        tc.verify_statement(
            envelope,
            task_list,
            key_pem=pem,
            environment=vector["environment"],
            audience=vector["audience"],
            now=vector["expires_at"],
        )


# ------------------------------------------ without cryptography (the builder VM's venv)

# The builder VM runs ``chutes_sandboxes_builder.cli run-batch`` with PYTHONPATH=src:builder in
# a venv holding only jsonschema and its dependencies, and its pipeline
# imports ``chutes_sandboxes.catalog``. Each check runs in a fresh interpreter whose imports are
# refused by a meta-path hook: everything but the standard library and the allowed modules, or
# only the modules named.
_IMPORT_GUARD = """
import importlib.abc, json, sys
mode, names = sys.argv[1], set(json.loads(sys.argv[2]))
for path in reversed(json.loads(sys.argv[3])):
    sys.path.insert(0, path)

def refused(name):
    top = name.partition(".")[0]
    if mode == "only":
        return top in names
    return top not in names and top not in sys.stdlib_module_names

class Guard(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if refused(name):
            raise ModuleNotFoundError(f"No module named {name!r} (refused here)", name=name)
        return None

already = {name for name in sys.modules if refused(name)}
assert mode != "only" or not already, sorted(already)  # nothing named was loaded at startup
sys.meta_path.insert(0, Guard())
"""


def _guarded(mode: str, names: set[str], body: str, *argv: str) -> subprocess.CompletedProcess:
    paths = [str(REPO_ROOT / "src"), str(REPO_ROOT / "builder")]
    code = _IMPORT_GUARD + body
    return subprocess.run(
        [sys.executable, "-I", "-B", "-c", code, mode, json.dumps(sorted(names)), json.dumps(paths)]
        + list(argv),
        capture_output=True,
        text=True,
        timeout=120,
        cwd=REPO_ROOT,
    )


def test_without_cryptography_the_check_fails_clearly_before_any_request() -> None:
    """Verification still needs cryptography: without it ``served_sets`` refuses with
    ``catalog_unsigned`` naming the package (and sends nothing), importing
    ``chutes_sandboxes.trust.catalog`` raises ``ModuleNotFoundError`` saying so, and
    ``catalog/statement.py`` exits 2 with that message."""
    body = """
import asyncio, runpy
from chutes_sandboxes import catalog

class Client:
    base_url = "https://vms.chutes.ai"

    async def sets_raw(self):
        raise AssertionError("a request was sent")

    sets_statement = sets_raw

try:
    asyncio.run(catalog.served_sets(Client()))
except catalog.CatalogUnsigned as exc:
    print("served", exc.error_code, exc.retryable, exc.message)
try:
    import chutes_sandboxes.trust.catalog
except ModuleNotFoundError as exc:
    print("trust", exc.name, exc)
tool = sys.argv[4]
sys.argv = [tool, "--help"]
runpy.run_path(tool, run_name="__main__")
"""
    proc = _guarded("only", {"cryptography"}, body, str(REPO_ROOT / "catalog/statement.py"))
    lines = proc.stdout.splitlines()
    assert lines == [
        f"served catalog_unsigned True {tc.NO_CRYPTOGRAPHY}",
        f"trust cryptography {tc.NO_CRYPTOGRAPHY}",
    ], proc.stderr[-2000:]
    assert proc.returncode == 2
    assert proc.stderr.strip().endswith(
        "statement.py needs the cryptography package, which is not installed"
    )
