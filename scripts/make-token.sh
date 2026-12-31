#!/usr/bin/env bash
# Prints a one-time enrollment token.   ./scripts/make-token.sh agent|collector|generator [scope] [max_uses]
set -euo pipefail
cd "$(dirname "$0")/.."
KIND="${1:-agent}"; SCOPE="${2:-}"; USES="${3:-1}"
docker compose exec -T ingest python - "$KIND" "$SCOPE" "$USES" <<'PY'
import json, os, sys, urllib.request
kind, scope, uses = sys.argv[1], sys.argv[2], int(sys.argv[3])
r = urllib.request.Request("http://localhost:8483/v1/admin/tokens", method="POST",
    data=json.dumps({"kind": kind, "scope": scope, "label": "cli", "ttl_hours": 24, "max_uses": uses}).encode(),
    headers={"X-Admin-Token": os.environ["INGEST_ADMIN_TOKEN"], "Content-Type": "application/json"})
print(json.load(urllib.request.urlopen(r))["token"])
PY
