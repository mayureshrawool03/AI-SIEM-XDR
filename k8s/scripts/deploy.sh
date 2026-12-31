#!/usr/bin/env bash
# Applies the plain manifests in order, substituting the image registry/tag (and optionally host names). No Helm/Kustomize.
# ClickHouse is EXTERNAL (its own VM): there is no ClickHouse and no migrate Job in this cluster. The schema and the four siem_* users must
# already exist on that server (db/clickhouse/migrations/ + the user/grant SQL). Tell the script where it is:
# Usage: REGISTRY=registry.example.com/team TAG=abc123 UI_HOST=siem.example.com \
#        CLICKHOUSE_URL=http://10.0.0.5:8123 CLICKHOUSE_CIDR=10.0.0.5/32 ./deploy.sh [--no-ollama]
# Without this script you can also: sed the placeholder image names yourself, then `kubectl apply -f k8s/manifests/`.
set -euo pipefail
cd "$(dirname "$0")/../manifests"
REGISTRY="${REGISTRY:?}"; TAG="${TAG:?}"; UI_HOST="${UI_HOST:-siem.example.com}"
CLICKHOUSE_URL="${CLICKHOUSE_URL:?set CLICKHOUSE_URL to the external ClickHouse HTTP address, e.g. http://10.0.0.5:8123}"
CLICKHOUSE_CIDR="${CLICKHOUSE_CIDR:?set CLICKHOUSE_CIDR to the address the pods may reach, e.g. 10.0.0.5/32 (a NetworkPolicy needs an IP range, not a name)}"
case "$CLICKHOUSE_URL" in http://*|https://*) ;; *) echo "CLICKHOUSE_URL must start with http:// or https://"; exit 1;; esac
# port taken from the URL; 8123 when the URL has none
CLICKHOUSE_PORT="$(printf '%s' "$CLICKHOUSE_URL" | sed -n 's#^[a-z]*://[^/:]*:\([0-9][0-9]*\).*#\1#p')"; CLICKHOUSE_PORT="${CLICKHOUSE_PORT:-8123}"
K="kubectl ${KUBECTL_CONTEXT:+--context $KUBECTL_CONTEXT}"
echo "context: $($K config current-context 2>/dev/null || kubectl config current-context)   namespace: siem"
[ "${YES:-}" = 1 ] || { read -r -p "Apply to this cluster? [y/N] " a; [ "$a" = y ] || exit 1; }
SKIP=""; [ "${1:-}" = "--no-ollama" ] && SKIP=70-ollama.yaml
apply() { sed -e "s#your-registry.example.com/#$REGISTRY/#g" -e "s#\(siemxdr-[a-z]*\):1.0.0#\1:$TAG#g" -e "s#siem.example.com#$UI_HOST#g" -e "s#__CLICKHOUSE_URL__#$CLICKHOUSE_URL#g" -e "s#__CLICKHOUSE_CIDR__#$CLICKHOUSE_CIDR#g" -e "s#__CLICKHOUSE_PORT__#$CLICKHOUSE_PORT#g" "$1" | $K apply -f -; }
for f in 00-namespace.yaml 05-config.yaml 08-networkpolicies.yaml; do apply $f; done
$K -n siem get secret siem-secrets ingest-tls >/dev/null || { echo "run gen-secrets.sh first"; exit 1; }
for f in 10-kafka.yaml 40-ingest.yaml 41-processor.yaml 42-writer.yaml 43-ai.yaml 50-api.yaml 51-ui.yaml 60-ingress.yaml; do apply $f; done
[ -z "$SKIP" ] && apply 70-ollama.yaml || echo "skipped Ollama: set AI_ENABLED to \"false\" in 05-config.yaml and re-apply it"
$K -n siem get pods
