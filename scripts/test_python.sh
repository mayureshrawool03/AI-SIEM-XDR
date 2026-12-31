#!/usr/bin/env bash
# One pytest process per file: some modules share names, and a single combined run can stall.
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="backend/services/common:backend/services/ai:backend/services:backend/services/processor"
export AI_DIR=backend/services/ai AI_SERVICE_TOKEN="${AI_SERVICE_TOKEN:-ci-token-not-a-secret-0123456789}"
rc=0
for f in backend/tests/test_*.py; do python3 -m pytest -q -p no:cacheprovider "$f" || rc=1; done
exit $rc
