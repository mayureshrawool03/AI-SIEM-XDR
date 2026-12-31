#!/usr/bin/env bash
# One command: secrets + certs + build + start + wait for health.   ./scripts/up.sh [--demo] [--ai]
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILES=()
for a in "$@"; do case $a in --demo) DEMO=1;; --ai) PROFILES+=(--profile ai);; esac; done
./scripts/init-env.sh
./scripts/gen-certs.sh
set -a; . ./.env; set +a
docker compose ${PROFILES[@]+"${PROFILES[@]}"} up -d --build
echo "Waiting for services to become healthy (first start pulls/builds images)..."
for i in $(seq 1 90); do
  bad=$(docker compose ps --format '{{.Name}} {{.Health}} {{.State}}' | grep -E 'starting|unhealthy|restarting' || true)
  [ -z "$bad" ] && break; sleep 4
done
./scripts/health.sh || true
[ "${DEMO:-}" = "1" ] && ./scripts/load-demo.sh
echo
echo "Console:  http://127.0.0.1:${UI_PORT:-8480}   (users admin/analyst/viewer, passwords in .env)"
echo "Load demo data:  ./scripts/load-demo.sh      Stop: ./scripts/down.sh"
