#!/usr/bin/env bash
# ./scripts/down.sh            stop containers, KEEP data volumes
# ./scripts/down.sh --purge    also delete all volumes (events, Kafka, models, agent identities) - asks first
set -euo pipefail
cd "$(dirname "$0")/.."
ALL=(--profile ai --profile demo --profile agent --profile legacy --profile collectors)
if [ "${1:-}" = "--purge" ]; then
  read -r -p "This DELETES all stored data. Type 'purge' to continue: " a; [ "$a" = "purge" ] || exit 1
  docker compose "${ALL[@]}" down -v --remove-orphans
else
  docker compose "${ALL[@]}" down --remove-orphans
fi
