# Kubernetes deployment

**Status (honest):** plain manifests (no Helm, no Kustomize) now exist in `manifests/`, with `scripts/gen-secrets.sh`,
`scripts/build-push.sh`, `scripts/deploy.sh`. They are **written but NOT applied or validated against any cluster yet**
(the only local cluster, kind `kind-zts-local`, was not running; kubeconform is not installed). Expect a first-run fix or two.
`collector/collector.yaml` is separate and also untested.

**ClickHouse is external (its own VM), and there is no migrate Job.** The manifests no longer deploy ClickHouse or run migrations. Before deploying you must have, on that server:
the `siem` database and all tables from `db/clickhouse/migrations/` (001 to 006, with `{{RETENTION_DAYS}}` replaced), and the four users `siem_writer`, `siem_processor`, `siem_api`, `siem_ai`
with their grants (one `GRANT` per table; see `backend/services/common/siemcommon/migrate.py` for the exact list). The HTTP port (default 8123) must be reachable from the pods. The old in-cluster
ClickHouse and migrate manifests are kept, unused, in `optional-in-cluster-clickhouse/`. Pods now simply retry until ClickHouse and the users are reachable; a wrong password shows up as login errors in
`kubectl -n siem logs deploy/<name>` and the api pod never becoming Ready (its health check pings ClickHouse).

## Install (plain kubectl)
```bash
# 1. build + push images for the nodes' CPU (prints TAG)
REGISTRY=registry.example.com/team PLATFORM=linux/amd64 k8s/scripts/build-push.sh
# 2. secrets: console/JWT/service tokens are generated; the four ClickHouse passwords are NOT generated: they must equal the ones the siem_* users
#    already have on the external ClickHouse (loaded here from your local .env without printing them). Also creates the ingest TLS cert (SAN = agent hostname)
set -a; . ./.env; set +a
INGEST_HOSTNAME=agents.siem.example.com k8s/scripts/gen-secrets.sh
# 3. edit before applying: StorageClass (commented `storageClassName`), 60-ingress.yaml (class/host/TLS), 05-config.yaml
# 4. deploy (asks you to confirm the kubectl context); add --no-ollama to skip AI (also set AI_ENABLED "false")
#    CLICKHOUSE_URL is the VM's HTTP address; CLICKHOUSE_CIDR is the range the NetworkPolicy lets pods reach (a policy needs an IP range, not a name)
REGISTRY=registry.example.com/team TAG=<tag> UI_HOST=siem.example.com CLICKHOUSE_URL=http://<vm-ip>:8123 CLICKHOUSE_CIDR=<vm-ip>/32 k8s/scripts/deploy.sh
```
Or by hand: replace `your-registry.example.com/` and `:1.0.0` in the manifests, then `kubectl apply -f k8s/manifests/` (ordered by file name;
re-run once if a Deployment races ahead of its dependency; replace `__CLICKHOUSE_URL__`, `__CLICKHOUSE_CIDR__` and `__CLICKHOUSE_PORT__` too). Agents connect to the `ingest-agents` LoadBalancer on :8482.
Console logins: `kubectl -n siem get secret siem-secrets -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d`.

Upgrade: build with a new TAG, re-run deploy.sh (delete the `kafka-init` Job first; it is idempotent; schema changes are applied by hand on the ClickHouse VM). Rollback: `kubectl -n siem rollout undo deploy/<name>`.
Uninstall: `kubectl delete ns siem` (deletes the PVCs and all data).

## Deviations from docker-compose (deliberate)
- kafka and ollama keep their image defaults (writable root fs): their entrypoints chown/generate config at start. ClickHouse is not deployed here (external VM).
- API ruleset is copied from the py image by an init container (a ConfigMap cannot hold the directory tree).
- No readiness gating on Kafka topics: processor/writer retry until `kafka-init` has created them.

## Target layout (original plan; the built layout is `manifests/` + `scripts/`)
```
k8s/
├── base/                    Kustomize base: namespace, workloads, services, probes, PDBs, NetworkPolicies
│   ├── kafka/               StatefulSet + headless Service + topics Job
│   ├── clickhouse/          StatefulSet + Service + ConfigMap (backend/clickhouse/config.d)
│   ├── migrate/             Job (migrations + least-privilege users); gates the rest
│   ├── ingest/ processor/ writer/ ai/   Deployments (image siemxdr-py, different commands)
│   ├── api/                 Deployment (+ ruleset ConfigMap or image layer)
│   ├── ui/                  Deployment + Service
│   ├── ollama/              optional StatefulSet + model-pull Job
│   └── networkpolicies/
├── overlays/dev|prod/       replica counts, resources, storage classes, ingress host, TLS issuer
├── collector/               Kubernetes collector (RBAC read-only)
├── scripts/                 gen-secrets.sh, build-push.sh, smoke-test.sh
├── README.md                this file
└── PROMPT.md                the setup prompt
```

## Workload map (from docker-compose.yml)
| Component | Kind | Port | State | Notes |
|---|---|---|---|---|
| kafka (3.8.0, KRaft) | StatefulSet | 9092 (internal) | PVC | single node, RF=1; topics created by a Job (`scripts/kafka-topics.sh`) |
| clickhouse | **external VM** | 8123 (HTTP) | on the VM | not deployed by these manifests; reached through `CLICKHOUSE_URL` in the `siem-config` ConfigMap; schema and users created by hand |
| ingest | Deployment | 8482 TLS (agents), 8483 admin (internal only) | PVC for SQLite (`/data`) | server cert SAN must match the public agent hostname |
| processor, writer | Deployment | – | – | Kafka consumers; scale only with partitions in mind |
| ai | Deployment (replicas: 1) | 8090 (internal) | – | gateway + background analysis worker (queue in ClickHouse, single worker); talks to Ollama and ClickHouse (`siem_ai` user); `AI_ENABLED=false` disables cleanly |
| api | Deployment | 8481 | – | needs `backend/ruleset` read-only (`/srv/ruleset`) |
| ui | Deployment | 8480 | – | proxies `/api` to the api Service |
| ollama (optional) | StatefulSet | 11434 (internal) | PVC | ~4 GB RAM CPU-only for a 3B model |

## Detection rollout switches (ConfigMap `siem-config`)
`AI_DETECT_MODE` (`off` / `shadow` default / `alerts`) is read by the `ai` pod; `WAZUH_RULES_ENABLED` (default `true`) and `AI_ONLY_ACKNOWLEDGED` (default `false`) by the processor. The Wazuh rules are turned off only when
`WAZUH_RULES_ENABLED=false` **and** `AI_ONLY_ACKNOWLEDGED=true`; AI-only operation also needs `AI_DETECT_MODE=alerts` and the ClickHouse grants in `db/clickhouse/grants/ai_alerts.grant.sql`. Read docs/ai-detection.md first. The `ai` pod's NetworkPolicy
already allows egress to the external ClickHouse, which is the only place it writes (no Kafka needed).

## Secrets (never in git or ConfigMaps)
`ADMIN_PASSWORD, ANALYST_PASSWORD, VIEWER_PASSWORD, JWT_SECRET, CH_WRITER_PASSWORD, CH_PROCESSOR_PASSWORD,
CH_API_PASSWORD, CH_AI_PASSWORD, INGEST_ADMIN_TOKEN, AI_SERVICE_TOKEN`, plus the ingest TLS Secret (cert, key, CA). The four `CH_*` passwords must match the users on the external ClickHouse; `CH_ADMIN_PASSWORD` is no longer used by the cluster. Set `COOKIE_SECURE=true`
when the UI is served over HTTPS.

## Network policy matrix (default deny)
ui → api · api → external ClickHouse (ipBlock), ingest-admin (8483), ai · ingest → kafka · processor → kafka, external ClickHouse · writer → kafka, external ClickHouse ·
ai → ollama, external ClickHouse · ingress → ui and ingest(8482). Never expose 8483, Kafka or Ollama, and keep ClickHouse's HTTP port reachable only from the cluster nodes.
(NetworkPolicy needs a CNI that enforces it.)

## Known limits
Single-node data plane (not HA); images built so far are arm64; Ollama on CPU is slow; the collector manifest is untested.
Going HA needs 3 Kafka brokers (RF=3), a replicated ClickHouse (outside this repo), and multiple ingest replicas behind a TCP load balancer.

## Quick checklist before you deploy
1. Pick the cluster context and namespace; confirm `kubectl config current-context`.
2. Decide StorageClass, ingress controller + hostname, TLS issuer, registry (+ pull secret), Ollama on/off.
3. Build and push the three images (`backend/services/Dockerfile`, `backend/api/Dockerfile`, `frontend/Dockerfile`) for the nodes' CPU architecture.
4. Run the prompt in `PROMPT.md`.
