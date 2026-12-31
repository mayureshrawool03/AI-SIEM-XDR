# Kavach on Kubernetes (external Kafka + external ClickHouse)

Images (built from backend/Dockerfile, Dockerfile.ai, Dockerfile.api and frontend/Dockerfile.git):

| Workload | Image | Port |
|---|---|---|
| ingest, processor, writer | `kavach-backend` | 8482 (agents, TLS), 8483 (admin, internal) |
| ai | `kavach-ai` | 8090 |
| api (+ init container that copies the ruleset from kavach-backend) | `kavach-api` | 8481 |
| ui | `kavach-frontend` | 8480 |
| ollama (optional, local model for AI) | `ollama/ollama` | 11434 |

Already in place (not installed by these files): Kafka with the `siem-*` topics, ClickHouse with the schema (migrations 001-007) and the four `siem_*` users.

## 1. Pull secret for the private registry
```
kubectl create ns kavach
kubectl -n kavach create secret docker-registry regcred \
  --docker-server=registry.example.com --docker-username=<user> --docker-password=<password>
```
## 2. Application secrets (passwords must equal the ClickHouse users' passwords)
```
export CH_WRITER_PASSWORD=... CH_PROCESSOR_PASSWORD=... CH_API_PASSWORD=... CH_AI_PASSWORD=...
NAMESPACE=kavach INGEST_HOSTNAME=agents.kavach.example.com ../scripts/gen-secrets.sh
```
## 3. Deploy
```
TAG=1.0.0 UI_HOST=kavach-siem.example.com ./deploy.sh      # add --no-ollama to skip the model server (then set AI_ENABLED "false" in 01-config.yaml)
```
Defaults baked into `deploy.sh` (override with env vars `CLICKHOUSE_URL`, `CLICKHOUSE_CIDR`, `KAFKA_BOOTSTRAP`, `KAFKA_NAMESPACE`, `KAFKA_CLUSTER`):
- ClickHouse VM: `http://10.40.100.230:8123`
- Kafka (Strimzi, namespace `kafka-wazuh`): `wazuh-kafka-cluster-kafka-bootstrap.kafka-wazuh.svc.cluster.local:9092`

## 4. Check
```
kubectl -n kavach get pods
kubectl -n kavach logs deploy/processor | tail
kubectl -n kavach get secret siem-secrets -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d     # console login: admin
```
## Automatic vulnerability data (feeds-worker, optional, off until you ask)
Imports CVE advisories (OSV) and Debian/Ubuntu package indexes for the hosts' distributions, on startup and every 24 h. Details, sizes and troubleshooting: `docs/vulnerability-feed.md`. Nothing is downloaded or written until you do ALL of this, in order:
1. **Code in the image.** `backend/Dockerfile` now also copies `services/feeds` and installs `gpgv` + the Debian/Ubuntu archive keyrings. The image clones your Bitbucket `beta` branch, so push the new/changed files there first, then rebuild with `--build-arg CACHEBUST=$(date +%s)` and push a NEW tag. `kavach-api` and `kavach-frontend` must be rebuilt too (the console shows the new states).
2. **ClickHouse (by hand, as admin, on 10.40.100.230).** Back up `siem.cve_feed`, `siem.package_latest` first. Apply `db/clickhouse/migrations/010_..., 011_..., 012_feed_scheduler.sql` (those not yet applied), then `db/clickhouse/grants/feeds.grant.sql` with a strong password in place of `<CH_FEEDS_PASSWORD>`. Check: `REGISTRY=... TAG=<new tag> ./feeds.sh check-schema` (read-only).
3. **Secret.** `kubectl -n kavach create secret generic siem-feeds --from-literal=CH_FEEDS_PASSWORD='<same password>'`
4. **Roll out the new api/ui, then the worker:** `TAG=<new tag> UI_HOST=... ./deploy.sh` (api/ui), then `WITH_FEEDS=1 TAG=<new tag> UI_HOST=... ./deploy.sh`. To prepare without any download, first set `FEEDS_ENABLED: "false"` in `11-feeds-worker.yaml`: the console then says "Automatic import off".
5. **Watch:** `kubectl -n kavach logs -f deploy/feeds-worker`, and the package page ("Automatic import"). `kubectl -n kavach top pod -l app=feeds-worker` during the first Ubuntu import; the limits (768 Mi memory, 3 Gi scratch) are estimates.
Stop: `FEEDS_ENABLED: "false"` and re-apply (or `kubectl -n kavach scale deploy/feeds-worker --replicas=0`). The one-off `feeds.sh` Job runner stays available for manual imports. Egress needed: `osv-vulnerabilities.storage.googleapis.com`, `deb.debian.org`, `security.debian.org`, `archive.ubuntu.com` (HTTPS), or your mirrors via `FEED_*` in `feeds-config`.

## Response channel (signer, optional, off until you ask)
Lets a person with the `dispatch_response` permission send an **approved, read-only host-triage** action to a host that has a responder installed (design: docs/response-channel-design.md; the host side: docs/responder.md). Nothing here is on by default.
1. **Kafka topic.** Create the topic **`siem-raw-endpoint`** on your Kafka (3 partitions, 7 days retention, like the other `siem-raw-*` topics) **before** rolling out ingest and processor. Without it process telemetry and triage results cannot flow (`scripts/kafka-topics.sh` does this for the compose setup).
2. **ClickHouse (by hand, as admin).** Apply `db/clickhouse/migrations/035_response_commands.sql`. Create the user first: `CREATE USER IF NOT EXISTS siem_signer IDENTIFIED WITH sha256_password BY '<password>'`, then run `db/clickhouse/grants/response_commands.grant.sql`. The signer may only READ the stored approvals.
3. **Signing key.** `python3 backend/services/signer/genkey.py ./signer.key` prints the key id and the PUBLIC key for the hosts' responder configuration. `kubectl -n kavach create secret generic signer-key --from-file=signer.key=./signer.key`, then **delete the local file**. Enable encryption at rest for Secrets and restrict who can read this one. Rotation: see the design.
4. **Tokens.** `kubectl -n kavach create secret generic siem-signer --from-literal=SIGNER_TOKEN="$(openssl rand -base64 48 | tr -dc A-Za-z0-9 | head -c 48)" --from-literal=INGEST_SIGNER_TOKEN="$(openssl rand -base64 48 | tr -dc A-Za-z0-9 | head -c 48)" --from-literal=CH_SIGNER_PASSWORD='<same password as step 2>'`.
5. **Images.** Rebuild **kavach-signer** (`backend/Dockerfile.signer`), **kavach-api**, **kavach-backend** (ingest, processor) and the frontend; push the code to the `beta` branch first. Roll out api, ingest and processor, then `WITH_SIGNER=1 TAG=<tag> UI_HOST=... ./deploy.sh`. One replica, a persistent volume for the ledger (back it up).
6. **Switch on, deliberately.** Set `RESPONSE_DISPATCH_ENABLED: "true"` in **both** `signer-config` (13-signer.yaml, then roll the deployment) and `siem-config`. The Response Actions page shows the state of both. Install responders only on a few non-critical hosts first (docs/responder.md).
Stop: set both switches back to `"false"` (the signer needs a restart), or `kubectl -n kavach scale deploy/signer --replicas=0`; on a host, stop its responder or empty its `enabled_actions`.

## Things to know
- The Ingress expects ingress-nginx and a TLS secret `siem-ui-tls` (see `09-ingress.yaml`); agents connect to the `ingest-agents` LoadBalancer on 8482.
- NetworkPolicies are not applied by `deploy.sh`. The optional set is in `optional/networkpolicies.yaml` (apply it only if you want per-pod isolation; it needs a CNI that enforces policies, and the UI policy must allow the namespace of your Gateway).
- The services use the Strimzi **plain internal listener on 9092** and assume it needs no TLS or login. If that listener has authentication, the services need extra settings (tell me). Check with: `kubectl -n kafka-wazuh get kafka wazuh-kafka-cluster -o jsonpath='{.spec.kafka.listeners}'`.
- Strimzi brokers hand out their own in-cluster names, which pods in `kavach` can resolve; the NetworkPolicies allow egress to pods labelled `strimzi.io/cluster=wazuh-kafka-cluster` in `kafka-wazuh`.
- Nothing here was applied to a cluster; the YAML parses, but treat the first deploy as the test.
- AI detection starts in `shadow` mode and Wazuh rules stay on. See docs/ai-detection.md before changing that.
