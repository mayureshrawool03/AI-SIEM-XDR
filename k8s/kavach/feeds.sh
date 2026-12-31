#!/usr/bin/env bash
# Run the vulnerability-data tool (feedctl.py) in the PRODUCTION cluster as a one-off Job, and stream its output.
#   REGISTRY=registry.example/kavach TAG=1.0.1 ./feeds.sh check-schema | status | hosts | refresh | import-cve ... | import-index ... | purge-demo
#   add --dry-run to refresh/import-* to download and verify without writing anything.       FEEDS_PRINT=1 ./feeds.sh ...   prints the manifests instead of applying them.
# Read-only commands (check-schema, status, hosts, --dry-run) use the console's siem_api database user (secret siem-secrets / CH_API_PASSWORD).
# Commands that write (refresh, import-*, purge-demo) need a database admin and use secret `siem-feeds-admin` that YOU create once and delete when done:
#   kubectl -n kavach create secret generic siem-feeds-admin --from-literal=CH_ADMIN_USER=<admin> --from-literal=CH_ADMIN_PASSWORD='<password>'
# The Job runs the image you already deploy (kavach-backend:$TAG, which contains /srv/feeds after the rebuild), non-root, read-only filesystem, no service account token.
set -euo pipefail
NS="${NAMESPACE:-kavach}"; K="${KUBECTL:-kubectl}"
REGISTRY="${REGISTRY:?set REGISTRY (the registry holding kavach-backend, as in deploy.sh)}"; TAG="${TAG:?set TAG (the image tag you deployed)}"
CLICKHOUSE_CIDR="${CLICKHOUSE_CIDR:-10.40.100.230/32}"; CLICKHOUSE_PORT="${CLICKHOUSE_PORT:-8123}"
[ $# -ge 1 ] || set -- status
CMD="$1"
case "$CMD" in check-schema|status|hosts|refresh|import-cve|import-index|purge-demo) ;; *) echo "unknown command: $CMD"; exit 2;; esac
for a in "$@"; do case "$a" in *[!A-Za-z0-9:._/=,@+%\ -]*|'') echo "refusing argument with unexpected characters: $a"; exit 2;; esac; done

READONLY=0
case "$CMD" in check-schema|status|hosts) READONLY=1;; esac
for a in "$@"; do [ "$a" = "--dry-run" ] && READONLY=1; done
if [ "$READONLY" = 1 ]; then
  CREDS='            - { name: CH_ADMIN_USER, value: siem_api }
            - { name: CH_ADMIN_PASSWORD, valueFrom: { secretKeyRef: { name: siem-secrets, key: CH_API_PASSWORD } } }'
else
  CREDS='            - { name: CH_ADMIN_USER, valueFrom: { secretKeyRef: { name: siem-feeds-admin, key: CH_ADMIN_USER } } }
            - { name: CH_ADMIN_PASSWORD, valueFrom: { secretKeyRef: { name: siem-feeds-admin, key: CH_ADMIN_PASSWORD } } }'
  if [ -z "${FEEDS_PRINT:-}" ] && ! $K -n "$NS" get secret siem-feeds-admin >/dev/null 2>&1; then
    echo "'$CMD' writes to ClickHouse and needs a database admin. Create the secret first (see the header of this script), run, then delete it."; exit 1
  fi
fi
ARGS=""; for a in "$@"; do ARGS="$ARGS, \"$a\""; done; ARGS="${ARGS#, }"
NAME="feeds-$(date +%s)"

POLICY="apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: feeds, namespace: $NS }
spec:
  podSelector: { matchLabels: { app: feeds } }
  policyTypes: [Ingress, Egress]
  egress:
    - to: [{ namespaceSelector: {}, podSelector: { matchLabels: { k8s-app: kube-dns } } }]
      ports: [{ protocol: UDP, port: 53 }, { protocol: TCP, port: 53 }]
    - to: [{ ipBlock: { cidr: $CLICKHOUSE_CIDR } }]
      ports: [{ protocol: TCP, port: $CLICKHOUSE_PORT }]
    - to: [{ ipBlock: { cidr: 0.0.0.0/0, except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16] } }]      # OSV and the distribution mirrors, public addresses only
      ports: [{ protocol: TCP, port: 443 }, { protocol: TCP, port: 80 }]"

JOB="apiVersion: batch/v1
kind: Job
metadata: { name: $NAME, namespace: $NS, labels: { app: feeds } }
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 3600
  activeDeadlineSeconds: 7200
  template:
    metadata: { labels: { app: feeds } }
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      enableServiceLinks: false
      imagePullSecrets: [{ name: regcred }]
      securityContext: { runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: feeds
          image: $REGISTRY/kavach-backend:$TAG
          workingDir: /srv/feeds
          command: [\"python3\", \"feedctl.py\"]
          args: [$ARGS]
          env:
            - { name: CLICKHOUSE_URL, valueFrom: { configMapKeyRef: { name: siem-config, key: CLICKHOUSE_URL } } }
$CREDS
            - { name: FEED_TMP_DIR, value: /data/tmp }
            - { name: FEED_DISTROS, value: \"${FEED_DISTROS:-}\" }
            - { name: FEED_ARCHES, value: \"${FEED_ARCHES:-}\" }
            - { name: FEED_VERIFY_GPG, value: \"${FEED_VERIFY_GPG:-require}\" }
            - { name: FEED_MAX_MB, value: \"${FEED_MAX_MB:-2048}\" }
          volumeMounts: [{ name: tmp, mountPath: /tmp }, { name: data, mountPath: /data }]
          resources: { requests: { cpu: 100m, memory: 256Mi, ephemeral-storage: 1Gi }, limits: { memory: 1536Mi, ephemeral-storage: 4Gi } }
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
      volumes:
        - { name: tmp, emptyDir: { sizeLimit: 256Mi } }
        - { name: data, emptyDir: { sizeLimit: 4Gi } }       # the downloaded OSV dump (Ubuntu ~820 MB) and package indexes live here; removed with the pod"

if [ -n "${FEEDS_PRINT:-}" ]; then printf '%s\n---\n%s\n' "$POLICY" "$JOB"; exit 0; fi

# the namespace uses default-deny network policies: this Job needs DNS, ClickHouse and public HTTPS
if $K -n "$NS" get networkpolicy default-deny >/dev/null 2>&1; then printf '%s\n' "$POLICY" | $K apply -f - >/dev/null; fi
printf '%s\n' "$JOB" | $K create -f - >/dev/null
echo "job $NAME created in namespace $NS: feedctl.py $*"
for i in $(seq 1 60); do
  phase="$($K -n "$NS" get pod -l job-name="$NAME" -o jsonpath='{.items[0].status.phase}' 2>/dev/null || true)"
  case "$phase" in Running|Succeeded|Failed) break;; esac; sleep 5
done
$K -n "$NS" logs -f "job/$NAME" || true
for i in $(seq 1 30); do
  ok="$($K -n "$NS" get job "$NAME" -o jsonpath='{.status.succeeded}' 2>/dev/null || true)"; bad="$($K -n "$NS" get job "$NAME" -o jsonpath='{.status.failed}' 2>/dev/null || true)"
  [ "${ok:-0}" = 1 ] && { echo "job finished: OK"; exit 0; }
  [ -n "$bad" ] && [ "$bad" != 0 ] && { echo "job finished: FAILED (exit status of feedctl.py is non-zero: see the output above)"; exit 1; }
  sleep 2
done
echo "job $NAME did not finish in time: kubectl -n $NS describe job $NAME"; exit 1
