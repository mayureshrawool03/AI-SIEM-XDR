#!/usr/bin/env bash
# Loads clearly-labelled SYNTHETIC demo events through the real ingest API (HTTPS -> Kafka -> processor -> ClickHouse).
set -euo pipefail
cd "$(dirname "$0")/.."
export DEMO_ENROLL_TOKEN="$(./scripts/make-token.sh generator '' 1)"
docker compose --profile demo up -d demo
echo "Demo generator started. Follow with: docker compose logs -f demo   (backfill ~1 min, then a live trickle)"
