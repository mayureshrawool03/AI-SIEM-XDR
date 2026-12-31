#!/usr/bin/env bash
# Prints container health and checks the end-to-end path (UI -> API -> ClickHouse).
cd "$(dirname "$0")/.."
set -a; . ./.env 2>/dev/null; set +a
docker compose ps --format 'table {{.Service}}\t{{.State}}\t{{.Health}}'
echo; echo "UI  :" $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${UI_PORT:-8480}/healthz")
echo "API :" $(curl -s "http://127.0.0.1:${UI_PORT:-8480}/api/health")
echo "Ingest TLS:" $(curl -s --cacert certs/ca.pem -o /dev/null -w '%{http_code}' "https://localhost:${INGEST_PORT:-8482}/healthz")
