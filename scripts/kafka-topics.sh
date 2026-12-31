#!/bin/bash
# Creates the documented topics (idempotent). See docs/kafka.md for the topic contract.
set -euo pipefail
K=/opt/kafka/bin/kafka-topics.sh
B=kafka:9092
mk() { # name partitions retention_ms
  $K --bootstrap-server $B --create --if-not-exists --topic "$1" --partitions "$2" --replication-factor 1 \
     --config retention.ms="$3" --config cleanup.policy=delete --config compression.type=producer >/dev/null
  echo "topic $1 ok"
}
D7=604800000; D30=2592000000
for t in logs fim inventory container k8s heartbeat endpoint; do mk "siem-raw-$t" 3 $D7; done
mk siem-normalized 3 $D7
mk siem-alerts 3 $D30
mk siem-findings 3 $D30
mk siem-state 3 $D7
mk siem-dlq 1 $D30
$K --bootstrap-server $B --list
