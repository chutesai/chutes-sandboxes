#!/usr/bin/env bash
# chutes-sandboxes local checks. Prints each command with its exit code and exits
# non-zero when any check fails. Usage:
#   scripts/check.sh [--sek8s <sek8s checkout>] [--chutes-api <chutes-api checkout>]
#     [--site <checkout of the site's backend>]
# With --sek8s, the byte copies of the sandbox runtime's shared module and fixtures are compared
# and a missing or differing copy FAILS, and the seed-run fixtures (tests/fixtures/seed_runs/,
# signed oracle runs from the runtime's scenario builder) are regenerated and compared, and the
# runner TD's no-core-dump controls are required in the runtime's measured guest image recipe
# (tools/check_runner_td_no_core.py). Without it, all three are reported as not run.
# docs/openapi.json is compared with its sources, with --chutes-api and --site also with the limits
# and error codes that the API and the site have.
# The runner corpus (the runtime's goldens, mutations, intake lines and release vectors) always
# runs against this package's copy of the shared module.
# The offline verifier's TEE tests (client 0.3.9: tests/unit/test_verify_trust.py,
# test_verify_bundle.py; client 0.4.0: test_verify_shared.py; the E2EE instance check I3 with
# Intel's real DCAP: test_e2ee_hardware.py; client 0.4.5's R7 over an attested run's export:
# test_verify_e2ee.py) need chutes-attest and dcap-qvl, which the Harbor env
# holds (its e2ee extra): they run in the Harbor env and
# fail, never skip, without the extra. With --verify-overlay <dir> (a directory holding another
# chutes-attest and dcap-qvl, for example
# `pip install --no-deps --target <dir> <chutes-attest wheel> <dcap-qvl wheel>`), that directory
# comes first on sys.path for them.
# The runner images' environments (envs/harbor and envs/qa) are also
# installed as the Containerfile installs them (uv sync --frozen --no-dev --no-editable, into a
# temporary directory), and tools/check_runner_verifiers.py checks with that interpreter that the
# runner's in-TD verifiers load: chutes-attest, dcap-qvl, PyJWT with the pinned nv-attest policy,
# pqcrypto. The QA env's interpreter also runs the QA image's cache probe (it imports the QA run's
# modules offline, with no agent harness installed).
set -u -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1

SEK8S=""
CHUTES_API=""
SITE=""
VERIFY_OVERLAY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --sek8s) SEK8S="$2"; shift 2 ;;
    --chutes-api) CHUTES_API="$2"; shift 2 ;;
    --site) SITE="$2"; shift 2 ;;
    --verify-overlay) VERIFY_OVERLAY="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

FAILED=0
run() {
  local label="$1"; shift
  echo "+ $*"
  "$@"
  local rc=$?
  echo "= exit $rc: $label"
  if [ "$rc" -ne 0 ]; then FAILED=1; fi
}

HARBOR=(uv run --frozen --project envs/harbor)
HARBOR_CURRENT=(uv run --frozen --project envs/harbor-current)
VERIFIERS=(uv run --frozen --project envs/verifiers)
VERIFIERS_05=(uv run --frozen --project envs/verifiers-05)
QA=(uv run --frozen --project envs/qa)

run "lock harbor" uv lock --check --project envs/harbor
run "lock harbor-current" uv lock --check --project envs/harbor-current
run "lock verifiers" uv lock --check --project envs/verifiers
run "lock verifiers-05" uv lock --check --project envs/verifiers-05
run "lock qa" uv lock --check --project envs/qa
run "ruff check" "${HARBOR[@]}" ruff check .
run "ruff format" "${HARBOR[@]}" ruff format --check .
run "mypy src" "${HARBOR[@]}" mypy
run "result fixtures" "${HARBOR[@]}" python tools/make_result_fixtures.py --check
run "hosted-plan fixture" "${HARBOR[@]}" python tools/make_hosted_plans_fixture.py --check
run "public API description" "${HARBOR[@]}" python tools/public_openapi.py --check \
  ${SITE:+--site "$SITE"} ${CHUTES_API:+--chutes-api "$CHUTES_API"}
run "public API description is OpenAPI 3.1" \
  uvx --from openapi-spec-validator==0.9.0 openapi-spec-validator docs/openapi.json
if [ -f tools/check_repo.py ]; then
  run "repository checks" "${HARBOR[@]}" python tools/check_repo.py
fi
if [ -n "$SEK8S" ]; then
  run "shared copies (sek8s)" "${HARBOR[@]}" python tools/sync_shared.py --check --sek8s "$SEK8S"
  run "seed-run fixtures (sek8s scenarios)" "${HARBOR[@]}" python tools/seed_runs.py --sek8s "$SEK8S" --check
  run "runner-TD no-core controls (sek8s recipe)" "${HARBOR[@]}" python tools/check_runner_td_no_core.py --sek8s "$SEK8S"
else
  echo "= not run: shared-copy comparison (no --sek8s root given)"
  echo "= not run: seed-run fixture regeneration (no --sek8s root given)"
  echo "= not run: runner-TD no-core controls (no --sek8s root given)"
fi
run "runner corpus (shared-module copy)" "${HARBOR[@]}" pytest -p no:cacheprovider -q tests/unit/test_runner_corpus.py
if [ -n "$CHUTES_API" ]; then
  run "API contract copies (chutes-api)" "${HARBOR[@]}" python tools/sync_shared.py --check --chutes-api "$CHUTES_API"
else
  echo "= not run: API contract-copy comparison (no --chutes-api root given)"
fi
VERIFY_TESTS=(
  tests/unit/test_verify_trust.py tests/unit/test_verify_bundle.py tests/unit/test_verify_shared.py
  tests/unit/test_e2ee_hardware.py tests/unit/test_verify_e2ee.py
  tests/harbor_pinned/test_variant_trial.py
)
if [ -n "$VERIFY_OVERLAY" ]; then
  run "verify extra (chutes-attest, dcap-qvl; overlay first)" env PYTHONPATH="$VERIFY_OVERLAY" \
    CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1 "${HARBOR[@]}" pytest -p no:cacheprovider -q \
    "${VERIFY_TESTS[@]}"
else
  run "verify extra (chutes-attest, dcap-qvl)" env \
    CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1 "${HARBOR[@]}" pytest -p no:cacheprovider -q \
    "${VERIFY_TESTS[@]}"
fi
RUNNER_ENVS="$(mktemp -d)"
for harness in harbor qa; do
  run "runner env $harness: uv sync --frozen --no-dev --no-editable" env \
    UV_PROJECT_ENVIRONMENT="$RUNNER_ENVS/$harness" uv sync -q --frozen --no-dev --no-editable \
    --project "envs/$harness"
  run "runner env $harness: in-TD verifiers (tools/check_runner_verifiers.py)" \
    "$RUNNER_ENVS/$harness/bin/python" -I -B tools/check_runner_verifiers.py
done
run "runner env qa: the QA image's cache probe (tools/runner_cache_probe.py --harness qa)" \
  "$RUNNER_ENVS/qa/bin/python" -I -B tools/runner_cache_probe.py --harness qa
rm -rf "${RUNNER_ENVS:?}"
run "pytest harbor env" "${HARBOR[@]}" pytest -p no:cacheprovider -q tests/unit tests/harbor_pinned
# The Harbor adapter's direct-use tests on the newest Harbor it is tested with. The other files of
# tests/harbor_pinned import the runner, which has its own Harbor alone.
run "pytest harbor-current env" "${HARBOR_CURRENT[@]}" pytest -p no:cacheprovider -q \
  tests/harbor_pinned/test_env_version.py tests/harbor_pinned/test_template_regex.py \
  tests/harbor_pinned/test_harbor_env.py tests/harbor_pinned/test_harbor_separate.py \
  tests/harbor_pinned/test_harbor_boundary.py tests/harbor_pinned/test_harbor_e2ee.py
# The QA run path in the QA image's env (envs/qa: no agent harness; its dev group adds
# pytest and the fake API's starlette).
run "pytest qa env" "${QA[@]}" pytest -p no:cacheprovider -q tests/unit/test_qa_runner.py \
  tests/unit/test_qa_runner_e2ee.py tests/unit/test_qa_gate.py tests/unit/test_qa_run.py \
  tests/unit/test_qa_graders.py tests/unit/test_qa_pack.py
# The runtime for verifiers 0.4.0, then the one for verifiers 0.5.
run "pytest verifiers env" "${VERIFIERS[@]}" pytest -p no:cacheprovider -q tests/verifiers_current
run "pytest verifiers-05 env" "${VERIFIERS_05[@]}" pytest -p no:cacheprovider -q tests/verifiers_05
# The client's own tests on the newer Pythons, with the newest releases of its libraries.
CLIENT_TESTS=(
  tests/unit/test_sandbox.py tests/unit/test_client.py tests/unit/test_first_use.py
  tests/unit/test_images.py tests/unit/test_hints.py tests/unit/test_credentials.py
  tests/unit/test_cli.py tests/unit/test_commands.py tests/unit/test_login.py
  tests/unit/test_mcp_server.py
  tests/unit/test_archives.py tests/unit/test_plans.py tests/unit/test_errors.py
)
for python in 3.13 3.14; do
  run "pytest client on Python $python" uv run --isolated --no-project --python "$python" \
    --with-editable . --with pytest --with starlette --with uvicorn --with pydantic --with pyyaml \
    python -m pytest -p no:cacheprovider -q "${CLIENT_TESTS[@]}"
done

if [ "$FAILED" -ne 0 ]; then
  echo "check.sh: FAILED"
  exit 1
fi
echo "check.sh: OK"
