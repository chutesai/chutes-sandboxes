"""Direct-use stack tests: the configuration, the password's custody, the canary
scan, the end-of-test sandbox checks and the evidence lines.

- **Configuration.** An uncommitted local TOML file passed with ``--stack-config``;
  ``tests/stack/stack-config.example.toml`` shows its shape. A missing or placeholder value
  raises ``StackPrerequisiteMissing``, so the test fails; it never skips.
- **Password custody.** The password file is read once into memory and the value is
  passed only as ``CHUTES_SANDBOX_TOKEN``: set for one test and removed after it, and given to a
  child process through its ``env`` mapping. Never in argv, a configuration file, a log or any
  written file, and never printed. pytest's long traceback prints every frame's arguments, so
  no fixture, test argument or helper argument holds it printably: it travels as a
  ``StackPassword``, and the mappings that carry it (an environment, the canary's forms) are
  ``Redacted``; ``reveal`` is called only where an environment mapping is built and where the
  canary computes its forms.
- **Canary.** Everything the tests produce is scanned in memory for the
  password in finite forms: raw, JSON-escaped, URL-encoded, base64 at three alignments (standard
  and URL-safe), and lowercase and uppercase hex. The scan claims no other encoding.
- **Ownership.** A test owns only the sandboxes its own
  creates returned or recovered: this process's ``CREATED_SANDBOXES`` entries since the test
  began, and the ids its child processes report (``REPORT_CREATED``, through the file named by
  ``STACK_CREATED_FILE``). Cleanup, the end-state checks and the canary's collection touch those
  alone; another caller's console sandboxes, even ones created meanwhile, are never touched.
- **Catalog statement.** Direct Harbor ``catalog_set`` and direct ``ChutesRuntime`` image
  resolution use ``GET /v1/sets`` only after its catalog statement verifies for the stack's
  origin. ``catalog_env`` takes the trust from the configuration (``catalog_audience``,
  ``catalog_environment``, ``catalog_key``) and checks it before any request; ``stack_env``
  sets exactly those variables for the test (and so for its children). Route worker on
  https://vms.chutes.ai needs none; route origin names the stack's origin in
  ``catalog_audience``.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

from tests.conftest import REPO_ROOT, StackPrerequisiteMissing

TOKEN_ENV = "CHUTES_SANDBOX_TOKEN"
URL_ENV = "CHUTES_SANDBOX_URL"
CREATED_FILE_ENV = "STACK_CREATED_FILE"
# Prepended to a child process's code: every sandbox id its client's creates return or recover
# (``record_created``) is appended to the file ``STACK_CREATED_FILE`` names, at once.
REPORT_CREATED = (
    "import os as _stack_os\n"
    "import chutes_sandboxes.client as _stack_client\n"
    "_stack_record = _stack_client.record_created\n"
    "def _stack_report(view, body):\n"
    "    _stack_record(view, body)\n"
    "    with open(_stack_os.environ['STACK_CREATED_FILE'], 'a') as _stack_out:\n"
    "        _stack_out.write(str(view['id']) + '\\n')\n"
    "_stack_client.record_created = _stack_report\n"
)
EXAMPLE = REPO_ROOT / "tests/stack/stack-config.example.toml"
EVIDENCE_FILE = "stack-evidence.jsonl"
_PLACEHOLDER = re.compile(r"^<.*>$", re.DOTALL)
# How long the end-of-test check waits for each sandbox's end state.
FINAL_WAIT_SECONDS = 900.0
# The client's per-attempt debug lines (chutes_sandboxes.client): one per request sent.
ATTEMPT = re.compile(r"^(GET|HEAD|POST|PUT|DELETE) \S+ (-> \d+|connect failure|lost reply)")
# A Harbor start budget of at least 1,800 s: capacity wait 600 + create wait 960 + setup
# (docs/INTEGRATE.md).
START_BUDGET_SECONDS = 1800.0
HARBOR_DEFAULT_BUILD_TIMEOUT = 600.0
# The end state every sandbox must reach (the acceptance's "closed, complete, verified, proven").
END_STATE = {
    "state": "closed",
    "transcript": "complete",
    "attestation": "verified",
    "verdict": "pass",
    "retirement": "proven",
}


# ------------------------------------------------------------------------- configuration


def _placeholder(value: Any) -> bool:
    return isinstance(value, str) and bool(_PLACEHOLDER.match(value.strip()))


@dataclass(frozen=True)
class StackConfig:
    path: Path
    route: str  # "worker" (site_url) or "origin" (api_url)
    url: str
    data: dict[str, Any]

    def value(self, key: str, section: str | None = None) -> Any:
        """A required value; missing or still a placeholder fails the test."""
        table = self.data.get(section, {}) if section else self.data
        name = f"{section}.{key}" if section else key
        if not isinstance(table, Mapping) or key not in table:
            raise StackPrerequisiteMissing(f"{self.path.name}: {name} is required")
        value = table[key]
        if _placeholder(value) or value in ("", None, []):
            raise StackPrerequisiteMissing(f"{self.path.name}: {name} is not filled in")
        if isinstance(value, list) and any(_placeholder(item) for item in value):
            raise StackPrerequisiteMissing(f"{self.path.name}: {name} is not filled in")
        return value

    def path_value(self, key: str, section: str | None = None) -> Path:
        path = Path(str(self.value(key, section))).expanduser()
        if not path.exists():
            name = f"{section}.{key}" if section else key
            raise StackPrerequisiteMissing(f"{self.path.name}: {name} does not exist")
        return path

    def task(self, key: str) -> Any:
        return self.value(key, "tasks")

    @property
    def max_members(self) -> int:
        value = self.value("max_members")
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 4:
            raise StackPrerequisiteMissing("max_members must be an integer from 1 to 4")
        return value

    @property
    def worker_version(self) -> str | None:
        return str(self.value("worker_version")) if self.route == "worker" else None


def load_stack_config(path: Path | str | None) -> StackConfig:
    if not path:
        raise StackPrerequisiteMissing("stack tests need --stack-config <file>")
    config_path = Path(path)
    if not config_path.is_file():
        raise StackPrerequisiteMissing(f"stack config not found: {config_path}")
    if config_path.resolve() == EXAMPLE.resolve():
        raise StackPrerequisiteMissing("the committed example holds placeholders; copy it")
    try:
        data = tomllib.loads(config_path.read_text())
    except tomllib.TOMLDecodeError as exc:
        raise StackPrerequisiteMissing(f"{config_path.name}: not TOML ({exc})") from None
    site, api = data.get("site_url"), data.get("api_url")
    if bool(site) == bool(api):
        raise StackPrerequisiteMissing(
            "give exactly one of site_url (route worker) or api_url (route origin)"
        )
    route = "worker" if site else "origin"
    config = StackConfig(config_path, route, "", data)
    url = str(config.value("site_url" if site else "api_url")).rstrip("/")
    if url.endswith("/v1") or not url.startswith("https://"):
        raise StackPrerequisiteMissing("the URL is an https origin without /v1")
    config = StackConfig(config_path, route, url, data)
    config.max_members  # noqa: B018 - checked when the configuration is loaded
    return config


CATALOG_SETTINGS = ("catalog_audience", "catalog_environment", "catalog_key")


def catalog_env(config: StackConfig) -> dict[str, str]:
    """The catalog trust variables this stack's clients need, from the configuration's optional
    ``catalog_audience`` (the stack's origin the statement names), ``catalog_environment`` (vms) and
    ``catalog_key`` (the publisher's public key file). The trust they give for ``config.url`` is
    checked here, before any request: without it every ``catalog_set`` trial and listed-build lookup
    fails ``catalog_unsigned``."""
    from chutes_sandboxes.trust import catalog as trust_catalog

    names = dict(
        zip(
            CATALOG_SETTINGS,
            (trust_catalog.AUDIENCE_ENV, trust_catalog.ENVIRONMENT_ENV, trust_catalog.KEY_ENV),
            strict=True,
        )
    )
    env: dict[str, str] = {}
    for key, name in names.items():
        if key in config.data:
            value = config.path_value(key) if key == "catalog_key" else config.value(key)
            env[name] = str(value)
    try:
        trust_catalog.catalog_trust(config.url, env)
    except trust_catalog.StatementError as exc:
        raise StackPrerequisiteMissing(
            f"{config.path.name}: GET /v1/sets cannot be checked against its catalog statement "
            f"({exc}); set catalog_audience to the stack's origin (https://vms.chutes.ai on "
            "the vms stack), and catalog_key for a stack without a built-in key"
        ) from None
    return env


def require_harbor() -> str:
    """The Harbor suites run in ``envs/harbor`` and ``envs/harbor-current`` (both ends of the
    adapter's tested range); anywhere else they fail."""
    try:
        import harbor

        from chutes_sandboxes.harbor import TESTED_HARBOR
    except ImportError as exc:
        raise StackPrerequisiteMissing(f"run the Harbor suites in envs/harbor ({exc})") from None
    version = getattr(harbor, "__version__", "unknown")
    if version not in TESTED_HARBOR:
        raise StackPrerequisiteMissing(
            f"Harbor {version} is not {' or '.join(TESTED_HARBOR)}: run the Harbor suites in "
            "envs/harbor or envs/harbor-current"
        )
    return version


def require_verifiers() -> str:
    """``ChutesRuntime`` needs verifiers: these suites run in ``envs/verifiers``."""
    try:
        import chutes_sandboxes.runtime  # noqa: F401
    except ImportError as exc:
        raise StackPrerequisiteMissing(f"run this suite in envs/verifiers ({exc})") from None
    return metadata.version("verifiers")


def build_timeout_multiplier(task_dirs: Iterable[Path]) -> float:
    """Harbor's environment-build multiplier that gives every one of ``task_dirs`` a start
    budget of at least ``START_BUDGET_SECONDS``."""
    shortest = None
    for task in task_dirs:
        toml = Path(task) / "task.toml"
        if not toml.is_file():
            raise StackPrerequisiteMissing(f"not a Harbor task: {task}")
        environment = tomllib.loads(toml.read_text()).get("environment") or {}
        seconds = float(environment.get("build_timeout_sec", HARBOR_DEFAULT_BUILD_TIMEOUT))
        shortest = seconds if shortest is None else min(shortest, seconds)
    if shortest is None:
        raise StackPrerequisiteMissing("no task given")
    return max(1.0, START_BUDGET_SECONDS / shortest)


def environment_versions() -> dict[str, str | None]:
    versions: dict[str, str | None] = {"python": sys.version.split()[0]}
    for name in ("harbor", "verifiers", "chutes-sandboxes"):
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = None
    return versions


# --------------------------------------------------------------------------- custody


class StackPassword:
    """The password in memory. Its ``repr`` and ``str`` are redacted, so a traceback that
    prints a frame holding it shows no value; ``reveal`` gives the value where an environment
    mapping is built (``child_env``, ``token_env``, the test's ``CHUTES_SANDBOX_TOKEN``) and
    where the canary computes its forms (``password_forms``)."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "<stack password: redacted>"

    __str__ = __repr__


class Redacted(dict):
    """A mapping whose ``repr`` and ``str`` show no contents: an environment that carries
    the password, or the password's forms."""

    def __repr__(self) -> str:
        return f"<{len(self)} entries: redacted>"

    __str__ = __repr__


def read_password(path: Path) -> StackPassword:
    """The password, read once into memory. Never printed or written anywhere."""
    value = path.read_bytes().rstrip(b" \t\r\n")
    if not value:
        raise StackPrerequisiteMissing("the password file is empty")
    return StackPassword(value.decode())


def token_env(password: StackPassword) -> Redacted:
    """The ``environ`` mapping a ``SandboxClient`` reads its bearer from: the token only."""
    return Redacted({TOKEN_ENV: password.reveal()})


def child_env(
    password: StackPassword, url: str, created_file: Path, base: Mapping[str, str] | None = None
) -> Redacted:
    """The environment mapping for a child process: the password only as
    ``CHUTES_SANDBOX_TOKEN``, and the file the child reports its created sandboxes to (its code
    starts with ``REPORT_CREATED``)."""
    env = {k: v for k, v in (os.environ if base is None else base).items() if k != TOKEN_ENV}
    env.pop("CHUTES_SANDBOX_EGRESS", None)
    env[URL_ENV] = url
    env[TOKEN_ENV] = password.reveal()
    env[CREATED_FILE_ENV] = str(created_file)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return Redacted(env)


# ---------------------------------------------------------------------------- canary


def _b64_cores(data: bytes) -> list[bytes]:
    """The inner core of the base64 encoding of ``data`` at offsets 0, 1 and 2 (standard and
    URL-safe), so an embedded encoding is found too (as infra/build/h/leak-scan-pw-forms.py)."""
    cores: list[bytes] = []
    for shift in range(3):
        encoded = base64.b64encode(b"\0" * shift + data)
        start = (shift * 4 + 2) // 3  # characters touched by the padding bytes
        end = len(encoded) - (4 if (shift + len(data)) % 3 else 0)
        core = encoded[start:end]
        if len(core) >= 12:
            cores.append(core)
            cores.append(core.replace(b"+", b"-").replace(b"/", b"_"))
    return cores


def password_forms(password: StackPassword) -> Redacted:
    value = password.reveal()
    raw = value.encode()
    return Redacted(
        {
            "raw": {raw},
            "json": {json.dumps(value)[1:-1].encode()},
            "url": {quote(value, safe="").encode(), quote_plus(value, safe="").encode()},
            "base64": set(_b64_cores(raw)),
            "hex": {raw.hex().encode(), raw.hex().upper().encode()},
        }
    )


def _as_bytes(data: bytes | str | Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode()
    return json.dumps(data, sort_keys=True, default=str).encode()


def scan_bytes(data: bytes, forms: Mapping[str, set[bytes]]) -> list[str]:
    """The names of the forms found in ``data`` (never the matching bytes)."""
    return sorted(name for name, needles in forms.items() if any(n in data for n in needles))


@dataclass
class Canary:
    """Collects what a test produced and scans it for the password at the end of the test."""

    # Never in the repr: the forms are the password's, and an item may carry one.
    forms: dict[str, set[bytes]] = field(repr=False)
    items: list[tuple[str, bytes]] = field(default_factory=list, repr=False)
    paths: list[Path] = field(default_factory=list)
    # What the test adds to its evidence line (written only when the test passed).
    evidence: dict[str, Any] = field(default_factory=dict)
    states: list[dict[str, Any]] = field(default_factory=list)
    # Ownership: where the test's children report their sandboxes, and this
    # process's ``CREATED_SANDBOXES`` length when the test began.
    created_file: Path | None = None
    created_from: int = 0

    def owned_ids(self) -> list[str]:
        """The sandboxes this test's creates returned or recovered, in this process and in its
        children; nothing else."""
        from chutes_sandboxes import client as client_mod

        ids = [str(e["sandbox_id"]) for e in client_mod.CREATED_SANDBOXES[self.created_from :]]
        if self.created_file is not None and self.created_file.exists():
            ids += [line for line in self.created_file.read_text().split() if line]
        return list(dict.fromkeys(ids))

    def add(self, label: str, data: bytes | str | Any) -> None:
        self.items.append((label, _as_bytes(data)))

    def add_path(self, path: Path) -> None:
        self.paths.append(Path(path))

    def safe(self, data: bytes | str | Any, limit: int = 4000) -> str:
        """``data`` for an assertion message: its tail, or a redaction notice (naming only the
        forms) when it carries the password, so a failure never prints it."""
        raw = _as_bytes(data)
        found = scan_bytes(raw, self.forms)
        if found:
            return f"<redacted: password form(s) {', '.join(found)} in this output>"
        return raw.decode(errors="replace")[-limit:]

    def hits(self) -> list[str]:
        found: list[str] = []
        for label, data in self.items:
            found += [f"{label}: {name}" for name in scan_bytes(data, self.forms)]
        for root in self.paths:
            if not root.exists():
                continue
            files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()]
            for item in files:
                if item.is_symlink():
                    continue
                found += [f"{item}: {name}" for name in scan_bytes(item.read_bytes(), self.forms)]
        return found


def count_attempts(lines: Iterable[str]) -> int:
    return sum(1 for line in lines if ATTEMPT.match(line))


def per_step_requests(lines: list[str], mark: str, steps: int) -> list[int]:
    """The per-attempt lines between consecutive marks (the agent logs a mark at each step and
    at its end), for the first ``steps`` steps."""
    counts: list[int] = []
    current: int | None = None
    for line in lines:
        if line.startswith(mark):
            if current is not None:
                counts.append(current)
            current = 0
        elif current is not None and ATTEMPT.match(line):
            current += 1
    if current is not None:
        counts.append(current)
    return counts[:steps]


# -------------------------------------------------------------- sandboxes and evidence


async def transcript_records(client: Any, sandbox_id: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    from_seq = 0
    for _ in range(10_000):
        page = await client.transcript(sandbox_id, from_seq)
        records += [item["record"] for item in page.get("records") or []]
        next_seq = page.get("next_from_seq")
        if next_seq is None or next_seq <= from_seq:
            return records
        from_seq = next_seq
    raise AssertionError("the transcript did not end")


async def close_left_open(client: Any, ids: Iterable[str]) -> list[str]:
    """DELETE every sandbox that is still open (a test that failed half way); returns their ids. A
    sandbox left open fails the test; the DELETE only frees its member. A sandbox that failed is not
    left open: the sandbox API fenced it and requested its retirement when it failed, so a DELETE
    starts nothing; ``final_state`` still reads and checks its end state."""
    left: list[str] = []
    for sandbox_id in ids:
        view = await client.get_sandbox(sandbox_id)
        if view.get("state") not in ("closing", "closed", "failed"):
            left.append(sandbox_id)
            await client.delete_sandbox(sandbox_id)
    return left


async def final_state(client: Any, sandbox_id: str, canary: Canary) -> dict[str, Any]:
    """Wait (up to ``FINAL_WAIT_SECONDS``) for the sandbox's end state and return it; the caller
    compares it with ``END_STATE``. ``closed`` and ``failed`` are terminal (a failed start never
    reaches ``closed``). The views, the whole transcript and every output it names are added to the
    canary scan."""
    deadline = time.monotonic() + FINAL_WAIT_SECONDS
    view: dict[str, Any] = {}
    while time.monotonic() < deadline:
        view = await client.get_sandbox(sandbox_id)
        done = (
            view.get("state") in ("closed", "failed")
            and (view.get("transcript") or {}).get("state") in ("complete", "incomplete")
            and (view.get("retirement") or {}).get("state") in ("proven", "failed")
        )
        if done:
            break
        await asyncio.sleep(10)
    attestation = await client.attestation(sandbox_id)
    egress = await client.egress(sandbox_id)
    records = await transcript_records(client, sandbox_id)
    canary.add(f"view {sandbox_id}", view)
    canary.add(f"attestation {sandbox_id}", attestation)
    canary.add(f"egress {sandbox_id}", egress)
    canary.add(f"transcript {sandbox_id}", records)
    for record in records:
        for stream in ("stdout", "stderr"):
            digest = ((record.get("data") or {}).get(stream) or {}).get("sha256")
            if digest:
                canary.add(
                    f"output {sandbox_id} {digest}", await client.outputs(sandbox_id, digest)
                )
    return {
        "sandbox_id": sandbox_id,
        "state": view.get("state"),
        "transcript": (view.get("transcript") or {}).get("state"),
        "attestation": (view.get("attestation") or {}).get("state"),
        "verdict": (attestation.get("verdict") or {}).get("result"),
        "retirement": (view.get("retirement") or {}).get("state"),
    }


async def finish_owned(client: Any, canary: Canary) -> tuple[list[str], list[dict[str, Any]]]:
    """The end of a stack test, on the sandboxes the test owns only (``Canary.owned_ids``):
    each one still open is deleted (and listed), then each end state is read and its views,
    transcript and outputs are added to the canary scan."""
    ids = canary.owned_ids()
    left_open = await close_left_open(client, ids)
    states = [await final_state(client, sandbox_id, canary) for sandbox_id in ids]
    return left_open, states


def ended_badly(states: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [s for s in states if {k: s.get(k) for k in END_STATE} != END_STATE]


def repo_commit() -> str:
    try:
        head = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        raise StackPrerequisiteMissing("the stack tests run from a chutes-sandboxes checkout")
    return head + ("-dirty" if dirty else "")


def require_evidence_fields(config: StackConfig) -> None:
    """What every evidence line records; checked before a test creates anything."""
    config.value("api_image")
    config.path_value("evidence_dir")
    config.worker_version  # noqa: B018 - required on the Worker route


def evidence_line(config: StackConfig, test: str, **fields: Any) -> dict[str, Any]:
    return {
        "test": test,
        "commit": repo_commit(),
        "route": config.route,
        "url": config.url,
        "worker_version": config.worker_version,
        "api_image": config.value("api_image"),
        "environment": environment_versions(),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        **fields,
    }


def record_evidence(
    config: StackConfig, line: Mapping[str, Any], forms: Mapping[str, set[bytes]]
) -> None:
    """Append one evidence line to ``<evidence_dir>/stack-evidence.jsonl``; a line that
    carries a password form is never written."""
    data = json.dumps(line, sort_keys=True, default=str)
    found = scan_bytes(data.encode(), forms)
    assert found == [], f"the evidence line carries password form(s) {found}; not written"
    directory = config.path_value("evidence_dir")
    with (directory / EVIDENCE_FILE).open("a") as out:
        out.write(data + "\n")
