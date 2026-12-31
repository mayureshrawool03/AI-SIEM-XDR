#!/usr/bin/env bash
# Creates the Kafka topics the SIEM/XDR pipeline needs (same names, partitions and retention as scripts/kafka-topics.sh and the kafka-init Job).
# Idempotent: topics that already exist are left as they are. Replication factor 1 matches the single-broker setup (override with REPLICATION).
#
# Usage (pick one):
#   k8s/scripts/create-kafka-topics.sh --k8s                     # run inside the in-cluster broker pod (kafka-0, namespace siem)
#   BOOTSTRAP=10.0.0.7:9092 k8s/scripts/create-kafka-topics.sh   # Kafka elsewhere; needs the Kafka CLI tools on this machine
# Variables: BOOTSTRAP (default localhost:9092) · KAFKA_TOPICS_BIN (default kafka-topics.sh on PATH, else /opt/kafka/bin/kafka-topics.sh)
#            REPLICATION (default 1) · NS (default siem) · POD (default kafka-0) · KUBECTL_CONTEXT (optional)
set -euo pipefail
REPLICATION="${REPLICATION:-1}"

if [ "${1:-}" = "--k8s" ]; then
  NS="${NS:-siem}"; POD="${POD:-kafka-0}"
  # re-run this same script inside the pod (the tool lives at /opt/kafka/bin there)
  exec kubectl ${KUBECTL_CONTEXT:+--context "$KUBECTL_CONTEXT"} -n "$NS" exec -i "$POD" -- env BOOTSTRAP=localhost:9092 REPLICATION="$REPLICATION" bash -s < "$0"
fi

B="${BOOTSTRAP:-localhost:9092}"
K="${KAFKA_TOPICS_BIN:-$(command -v kafka-topics.sh || true)}"; K="${K:-/opt/kafka/bin/kafka-topics.sh}"
[ -x "$K" ] || { echo "kafka-topics.sh not found ($K). Set KAFKA_TOPICS_BIN or use --k8s." >&2; exit 1; }

mk() {  # name partitions retention_ms
  "$K" --bootstrap-server "$B" --create --if-not-exists --topic "$1" --partitions "$2" --replication-factor "$REPLICATION" \
       --config retention.ms="$3" --config cleanup.policy=delete --config compression.type=producer >/dev/null
  echo "topic $1 ok"
}
D7=604800000     # 7 days
D30=2592000000   # 30 days
for t in logs fim inventory container k8s heartbeat; do mk "siem-raw-$t" 3 $D7; done
mk siem-normalized 3 $D7
mk siem-alerts     3 $D30
mk siem-findings   3 $D30
mk siem-state      3 $D7
mk siem-dlq        1 $D30

echo; echo "topics on $B:"; "$K" --bootstrap-server "$B" --list | grep '^siem-' | sort
