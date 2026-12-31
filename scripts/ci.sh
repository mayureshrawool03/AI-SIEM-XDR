#!/usr/bin/env bash
# The checks a change must pass, in one place: the pipeline (bitbucket-pipelines.yml) and a developer run exactly the same commands.
#   ./scripts/ci.sh            everything below, in order, and a summary
#   ./scripts/ci.sh static     syntax, data files, migrations, .gitignore, secret scan, line endings   (scripts/ci_static.py)
#   ./scripts/ci.sh python     the host unit tests of the Python services and tools (no Docker, no network)
#   ./scripts/ci.sh node       the API and console tests (Node 20+, no dependencies to install)
# Needs: python3 (+ pytest requests jsonschema fastapi httpx pyyaml cryptography for the python and static stages; without cryptography the signer tests are SKIPPED), node. Nothing is built, started, fetched or written outside the working tree.
set -uo pipefail
cd "$(dirname "$0")/.."
stage="${1:-all}"
failed=()

run() {   # run <name> <command...>: keeps going after a failure so one run reports every broken stage
  local name="$1"; shift
  echo "==> $name"
  if "$@"; then echo "    $name: ok"; else echo "    $name: FAILED"; failed+=("$name"); fi
}

static() { python3 scripts/ci_static.py; }

python_tests() {
  export PYTHONPATH="backend/services/common:backend/services/ai:backend/services:backend/services/processor" AI_DIR="backend/services/ai" AI_SERVICE_TOKEN="${AI_SERVICE_TOKEN:-ci-token-not-a-secret-0123456789}"
  local ok=0
  # test_deploy_http imports the ingest service's `app`, the same module name as the AI service's: it must run in its own interpreter
  python3 -m pytest -q -p no:cacheprovider $(ls backend/tests/test_*.py | grep -v test_deploy_http) || ok=1
  if [ -f backend/tests/test_deploy_http.py ]; then
    python3 -m pytest -q -p no:cacheprovider backend/tests/test_deploy_http.py || ok=1
  else
    echo "note: backend/tests/test_deploy_http.py is not in the tree; its stage was skipped"   # pytest exits 4 on a missing file, which failed the whole stage
  fi
  return $ok
}

node_tests() {
  local ok=0
  (cd backend/api && node --test test/*.test.cjs) || ok=1
  (cd frontend && node --test test/*.test.cjs) || ok=1
  return $ok
}

case "$stage" in
  static) run static static ;;
  python) run python python_tests ;;
  node)   run node node_tests ;;
  all)    run static static; run python python_tests; run node node_tests ;;
  *) echo "usage: $0 [all|static|python|node]"; exit 2 ;;
esac

echo
if [ "${#failed[@]}" -eq 0 ]; then echo "CI: all stages passed"; else echo "CI: FAILED: ${failed[*]}"; exit 1; fi
