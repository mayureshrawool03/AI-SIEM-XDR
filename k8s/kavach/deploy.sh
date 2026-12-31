#!/usr/bin/env bash
# Deploys the Kavach SIEM/XDR stack: ui (kavach-frontend), api (kavach-api), ai (kavach-ai), ingest/processor/writer (kavach-backend), ollama.
# Kafka and ClickHouse are EXTERNAL and already running (topics created, schema + users created). Nothing here installs them.
#
#   TAG=1.0.0 UI_HOST=kavach-siem.example.com ./deploy.sh [--no-ollama]
# Defaults: ClickHouse 10.40.100.230:8123, Kafka wazuh-kafka-cluster in namespace kafka-wazuh (override with the env vars below).
#
# Order of use: (1) create the regcred pull secret, (2) ../scripts/gen-secrets.sh, (3) this script. See README.md.
set -euo pipefail
cd "$(dirname "$0")"
REGISTRY="${REGISTRY:-registry.example.com/utility/kavach}"; TAG="${TAG:?set TAG (the image tag you pushed)}"; UI_HOST="${UI_HOST:?set UI_HOST, e.g. kavach-siem.example.com}"
# ClickHouse VM (outside the cluster)
CLICKHOUSE_URL="${CLICKHOUSE_URL:-http://10.40.100.230:8123}"; CLICKHOUSE_CIDR="${CLICKHOUSE_CIDR:-10.40.100.230/32}"
# Kafka: Strimzi cluster "wazuh-kafka-cluster" in namespace kafka-wazuh, plain listener 9092 (in-cluster service name)
KAFKA_NAMESPACE="${KAFKA_NAMESPACE:-kafka-wazuh}"; KAFKA_CLUSTER="${KAFKA_CLUSTER:-wazuh-kafka-cluster}"
KAFKA_BOOTSTRAP="${KAFKA_BOOTSTRAP:-$KAFKA_CLUSTER-kafka-bootstrap.$KAFKA_NAMESPACE.svc.cluster.local:9092}"
case "$CLICKHOUSE_URL" in http://*|https://*) ;; *) echo "CLICKHOUSE_URL must start with http:// or https://"; exit 1;; esac
case "$KAFKA_BOOTSTRAP" in *:[0-9]*) ;; *) echo "KAFKA_BOOTSTRAP must be host:port"; exit 1;; esac
CLICKHOUSE_PORT="$(printf '%s' "$CLICKHOUSE_URL" | sed -n 's#^[a-z]*://[^/:]*:\([0-9][0-9]*\).*#\1#p')"; CLICKHOUSE_PORT="${CLICKHOUSE_PORT:-8123}"
KAFKA_PORT="${KAFKA_BOOTSTRAP##*:}"
K="kubectl ${KUBECTL_CONTEXT:+--context $KUBECTL_CONTEXT}"
echo "context: $($K config current-context)   namespace: kavach   images: $REGISTRY/kavach-*:$TAG"
[ "${YES:-}" = 1 ] || { read -r -p "Apply to this cluster? [y/N] " a; [ "$a" = y ] || exit 1; }
apply() { sed -e "s#__REGISTRY__#$REGISTRY#g" -e "s#__TAG__#$TAG#g" -e "s#siem.example.com#$UI_HOST#g" \
  -e "s#__CLICKHOUSE_URL__#$CLICKHOUSE_URL#g" -e "s#__CLICKHOUSE_CIDR__#$CLICKHOUSE_CIDR#g" -e "s#__CLICKHOUSE_PORT__#$CLICKHOUSE_PORT#g" \
  -e "s#__KAFKA_BOOTSTRAP__#$KAFKA_BOOTSTRAP#g" -e "s#__KAFKA_NAMESPACE__#$KAFKA_NAMESPACE#g" -e "s#__KAFKA_CLUSTER__#$KAFKA_CLUSTER#g" -e "s#__KAFKA_PORT__#$KAFKA_PORT#g" "$1" | $K apply -f -; }
for f in 00-namespace.yaml 01-config.yaml; do apply $f; done      # NetworkPolicies are NOT applied (see optional/networkpolicies.yaml)
$K -n kavach get secret regcred >/dev/null 2>&1 || { echo "missing pull secret 'regcred' (private registry). See README.md step 1."; exit 1; }
$K -n kavach get secret siem-secrets ingest-tls >/dev/null || { echo "run ../scripts/gen-secrets.sh first (README.md step 2)"; exit 1; }
for f in 03-ingest.yaml 04-processor.yaml 05-writer.yaml 06-ai.yaml 07-api.yaml 08-ui.yaml 09-ingress.yaml; do apply $f; done
# Automatic vulnerability-data importer. Needs migration 012 + the siem_feeds user on ClickHouse and the secret siem-feeds (README.md, "Automatic vulnerability data").
# Skipped unless you ask: it downloads feeds (Ubuntu ~820 MB) and writes to ClickHouse, so it is never started by accident.   WITH_FEEDS=1 ./deploy.sh
if [ "${WITH_FEEDS:-}" = 1 ]; then
  $K -n kavach get secret siem-feeds >/dev/null 2>&1 || { echo "missing secret 'siem-feeds' (CH_FEEDS_PASSWORD). See README.md, Automatic vulnerability data."; exit 1; }
  apply 11-feeds-worker.yaml
else echo "skipped feeds-worker (set WITH_FEEDS=1 to deploy the automatic vulnerability-data importer)"; fi
# Response-command signer (docs/response-channel-design.md). Needs migration 035 + grants/response_commands.grant.sql, the Secrets siem-signer and signer-key, and the images kavach-signer, kavach-api and kavach-backend rebuilt.
# Skipped unless you ask. It signs nothing until RESPONSE_DISPATCH_ENABLED is "true" in BOTH signer-config and siem-config.   WITH_SIGNER=1 ./deploy.sh
if [ "${WITH_SIGNER:-}" = 1 ]; then
  $K -n kavach get secret siem-signer signer-key >/dev/null 2>&1 || { echo "missing secret 'siem-signer' (SIGNER_TOKEN, INGEST_SIGNER_TOKEN, CH_SIGNER_PASSWORD) or 'signer-key' (signer.key). See README.md, Response channel."; exit 1; }
  apply 13-signer.yaml
else echo "skipped signer (set WITH_SIGNER=1 to deploy the response-command signer; it signs nothing until dispatch is switched on)"; fi
if [ "${1:-}" = "--no-ollama" ]; then echo "skipped Ollama: set AI_ENABLED to \"false\" in 01-config.yaml and re-apply it"; else apply 10-ollama.yaml; fi
$K -n kavach get pods
