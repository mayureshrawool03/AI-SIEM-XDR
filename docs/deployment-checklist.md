# Production deployment checklist (migrations 018-031 and the 2026-11-24..27 work)

Written 2026-11-27 from the repository files (migrations, grants, rollbacks, `k8s/kavach/*`, `siemcommon/migrate.py`).
**Nothing in this list has been executed.** The production state (which migrations are already applied, which image tag runs) was not inspected; step 0 finds that out with read-only queries.

Why this is manual: ClickHouse is an external VM whose tables and `siem_*` users were created by hand, and `k8s/kavach` has no migrate Job. So migrations, grants and users are applied by an administrator. Every migration uses `IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS`, so re-running one is safe; each has a `rollback/NNN_*.down.sql`.

## 0. Before touching anything (read-only)
1. Take a backup: `scripts/backup.py` (needs `grants/backup.grant.sql`; backups hold account hashes and audit data, never commit them).
2. Find the current schema level. Run as an admin user on the ClickHouse VM:
```sql
SELECT name FROM system.tables WHERE database='siem' ORDER BY name;
SELECT table, name FROM system.columns WHERE database='siem'
  AND ((table='app_users' AND name='must_change') OR (table='response_actions' AND name='incident_id') OR (table='agent_status' AND name='metrics'));
SELECT name FROM system.users WHERE name LIKE 'siem_%';
```
Compare the table list with the table below. Apply only what is missing, in numeric order.
3. Record the running image tags: `kubectl -n kavach get deploy -o wide`.

## 1. ClickHouse migrations (admin user, in numeric order; 001-017 are assumed applied, confirm in step 0)
| Mig | Creates / changes | Used by |
|---|---|---|
| 017 | `app_users.must_change` (ALTER) | forced first-login password change. **Until applied, admin user create/reset answers 503.** |
| 018 | `slack_outbox` | Slack incident alerts |
| 019 | `response_actions.incident_id` (ALTER) | incident to response link |
| 020 | `asset_attributes` | criticality/ownership |
| 021 | `rule_suppressions` | suppressions |
| 022 | `agent_status` | agent status page, Host Overview |
| 023 | `agent_status.metrics` (ALTER) | host resource metrics |
| 024 | `recommendation_actions` | recommendations |
| 025 | `slack_settings`, `slack_finding_state` | Slack finding notifications (needs 018 first) |
| 026 | `detection_rules`, `rule_engine_status` | managed/custom rules |
| 027 | `host_config_checks`, `guidance_sources` | configuration assessment |
| 028 | `analysis_history` | AI Analysis workspace |
| 029 | `ai_detect_runs` | AI Detections tab |
| 030 | `correlation_runs`, `correlation_findings` | correlation engine (optional; see "Correlation engine" below) |
| 031 | views `events_ecs`, `alerts_ecs` | ECS mapping (docs/ecs.md): additive views, no storage change; rollback drops only the views |
| 032 | `process_events`, `network_events` | endpoint process / connection telemetry (docs/process-telemetry.md); retention `ENDPOINT_RETENTION_DAYS` (default 30) |
| 033 | views `events_ecs`, `alerts_ecs` (re-created) | ECS fields for the endpoint telemetry; rollback restores the 031 views |
| 034 | pid / ppid indexes on `process_events`, `network_events` | process tree speed (docs/process-tree.md); optional `MATERIALIZE INDEX` for old data |

Files: `db/clickhouse/migrations/NNN_*.sql`. 015-016 (threat intel + auto feeds) are also required for the Threat Intelligence page; they were never confirmed as applied.

## 2. Grants (admin user, one table per GRANT, after the matching migration)
Order matters only where noted. Files in `db/clickhouse/grants/`:
`app_users` (017), `slack` (018) then `slack_findings` (025), `ops_priority` (019-021), `agent_status` (022-023), `recommendations` (024), `detection_rules` (026), `config_assessment` (027), `analysis_history` (028), `ai_detect_runs` (029). If threat intel is not yet applied: `threat_intel` then `threat_intel_auto`. If the feeds-worker is wanted: `feeds` and a `siem_feeds` user with the password in secret `siem-feeds`.

Gotcha (root cause of the "configuration results missing" report): the **writer** must be allowed to INSERT `host_config_checks`, and the fixed writer code (allow-list) is only in the new backend image, so grants alone are not enough.

## 3. Images: rebuild all four, then roll in this order
Why all four: processor/writer/ingest fixes (UTF-8 feed read, writer allow-list, rule engine, config checks) live in **backend**; the AI service, API and console changed too.
| Image | Dockerfile (per `k8s/kavach/README.md`) |
|---|---|
| kavach-backend (ingest, processor, writer) | `backend/Dockerfile` |
| kavach-ai | `backend/Dockerfile.ai` |
| kavach-api | `backend/Dockerfile.api` |
| kavach-frontend | `frontend/Dockerfile.git` |

Roll order: migrations + grants, then writer and processor, then ai, then api, then ui. Reason: new tables must exist before the code that reads them; the API tolerates missing tables with 503 `migration_required`, but the writer/processor should not run old schema assumptions.

**Inconsistencies found while writing this, and their status (2026-11-27):**
1. Build path: **resolved.** The Kubernetes deployment uses `kavach-backend/-ai/-api/-frontend` (table above). `k8s/scripts/build-push.sh` (`siemxdr-*`) and `k8s/manifests/` are Compose-era and are marked legacy.
2. `:latest` pins: **resolved.** `07-api.yaml` (init container + api) and `11-feeds-worker.yaml` now use `__REGISTRY__/kavach-*:__TAG__` like the other workloads, so `deploy.sh TAG=x` updates everything. Rendered with deploy.sh's own substitutions: no placeholder left, 23 YAML documents parse, all workload images share one tag. **Not applied to any cluster.** Still on the old names: `k8s/collector/collector.yaml` (`kavach-backend:latest`, applied separately) and the reference snapshots in `k8s/kavach/expanded/`; update the collector's image when you next redeploy it.
3. Agent kit: **1.5.0 packages built, unsigned** (`dist/agent-1.5.0/`, git-ignored): linux sha256 `400b4978...58e`, macos `ab273ee4...450`, windows `ed61322a...087`; public CA only, no private key inside. Signing needs your Ed25519 private key (`scripts/sign-agent-manifest.cjs`), then publish the manifest. Not run on any real host.
4. Migration 017 gates user management (503 until applied).

## 3b. Correlation engine (optional, Phase 2; nothing is deployed unless you ask)
Do this only when you want correlation. It is independent of the rest: everything above works without it, and a rule page that cannot reach it says so.
1. **Images:** `backend/Dockerfile` and `backend/Dockerfile.ai` now copy `services/correlator`. Push to the `beta` branch, rebuild **kavach-backend and kavach-ai** (the ai pod validates correlation rules; an old ai image answers "the correlation engine is not in this image"), plus kavach-api and kavach-frontend.
2. **ClickHouse (admin):** apply `migrations/030_correlation.sql`; `CREATE USER IF NOT EXISTS siem_correlator IDENTIFIED WITH sha256_password BY '<password>'`; run `grants/correlation.grant.sql`. Read-only on events/alerts/rules/suppressions; writes only `correlation_runs`, `correlation_findings`, `job_locks` (and alerts, used only in alerts mode).
3. **Secret:** `kubectl -n kavach create secret generic siem-correlator --from-literal=CH_CORRELATOR_PASSWORD='<same password>'`.
4. **Deploy** api/ui/ai first, then `WITH_CORRELATOR=1 TAG=<tag> UI_HOST=<host> ./deploy.sh` (one replica; starts in **shadow** mode: findings only, no alert). `deploy.sh` refuses without the secret.
5. **Verify:** the Correlation page shows *Running* after about a minute; `kubectl -n kavach logs deploy/correlator`; a rule's drawer says *Running* only after a pass for its active version. Memory: about 1.5 KB per row read.
6. **Go to alerts mode only after** reviewing shadow findings: set `CORRELATION_MODE: "alerts"` in `correlator-config` and re-apply. Rollback: scale to 0 or `CORRELATION_MODE: "off"`; schema: `rollback/030_correlation.down.sql`, `grants/correlation.revoke.sql` (alerts it raised stay in `siem.alerts`).
Details and measured cost: `docs/correlation.md`. Verified so far on a scratch stack only: the files parse and render, the image layout imports (simulated by copying the directories), compose and by-hand grants are identical, and the runner works against a real ClickHouse; **no image was built and no manifest was applied**.

## 3c. ECS mapping (Phase 2e; additive, safe to apply at any time)
Apply `migrations/031_ecs_views.sql` and `033_ecs_views_endpoint.sql` (two views each, re-created in order; `siem_api` already reads `siem.*`). Rebuild **api** (now copies `ecs_mapping.json` + `ecs_subset.json` into `/app/schemas`) and **frontend**. Without the migration the ECS routes answer 503 `migration_required` and the event page says the ECS view is unavailable; without the files in the api image `GET /api/ecs/schema` answers `schema_missing`. Verify: console **ECS Mapping** shows *Applied* and 73 / 33 fields; open any event and look for the "ECS view" block. Details and limits: `docs/ecs.md`. Verified on a scratch ClickHouse only.

## 4. Configuration and secrets (all optional unless you want the feature)
| Secret / env | Feature | If missing |
|---|---|---|
| `siem-slack` (`NOTIFY_SLACK_WEBHOOK_URL`) | Slack alerts and findings | Slack stays off |
| `siem-metrics` (`METRICS_TOKEN`) | `/metrics` | stays off |
| `siem-feeds` (`CH_FEEDS_PASSWORD`), `WITH_FEEDS=1` | automatic CVE feed importer (downloads large files, e.g. Ubuntu ~820 MB) | not deployed |
| `siem-ti-feeds` | keyed threat-intel feeds | those feeds not syncable |
| `siem-correlator` (`CH_CORRELATOR_PASSWORD`) | correlation engine | the correlator is not deployed (deploy.sh refuses) |
| `CH_AI_PASSWORD`, `AI_SERVICE_TOKEN`, Ollama `AI_ENABLED` | AI | AI off, everything else works |
`CH_*_PASSWORD` values must equal the ClickHouse users' passwords.

## 5. Agents
Order: backend images first, agents last (see `docs/configuration-assessment.md`). Build a 1.5.0 kit, enroll a single test host first, confirm its first heartbeat reports the new version, then roll out. Kubernetes collector (`k8s/collector`) needs a redeploy only for the K8s inventory changes.

## 6. Verification after deploy (read-only unless noted)
- `kubectl -n kavach get pods`; logs of processor/writer/ai for errors (look for `feed refresh failed`, `ILLEGAL_AGGREGATION`, `migration_required`).
- `python -m siemcommon.migrate check` from the backend image: reports missing tables/columns with the migration number.
- Console: Agents page (version, heartbeat), Vulnerabilities (non-empty after each host's next inventory, up to 1 h), Configuration assessment, Threat Intelligence, AI Analysis (health state), Users (password-change flag).
- Live e2e scripts under `backend/tests/*_checks.py` need `.env` and lock the `admin` login for 5 minutes after repeated runs; run them only with your explicit go-ahead.

## 7. Rollback
**Order trap (found by running it):** `grants/feeds.revoke.sql` drops the `siem_feeds` user, so run `threat_intel_auto.revoke.sql` (and `threat_intel.revoke.sql`) **before** it; in alphabetical order the later REVOKEs fail with `UNKNOWN_ROLE`. `grants/backup.grant.sql` needs the hand-created `siem_backup` user first.

Per migration: `db/clickhouse/rollback/NNN_*.down.sql`; per grant: `grants/*.revoke.sql`. Images: `kubectl -n kavach rollout undo deploy/<name>` (works only if the previous tag is still pullable; with `:latest` it may not be, so record tags in step 0). Agents: re-enroll with the previous kit. Roll back code before schema, never the reverse.

## Verified on a scratch ClickHouse 26.9 (2026-11-27, local, not production)
- `python -m siemcommon.migrate` applied all 29 migrations with 0 errors; `migrate check` passed.
- Every statement in `db/clickhouse/grants/*.grant.sql` (79) ran; all `rollback/*.down.sql` (47 statements) ran in reverse (75 to 40 tables) and all migrations re-applied cleanly (75 tables): idempotent.
- The real API, running as the least-privilege `siem_api` user, answered 129 of 155 GET routes without a database error (22 take path parameters and were not called; 25 of the 133 answered with validation 4xx for missing parameters, as designed). The 4 that failed need services that were not running (ingest admin, `ai`).
- Bug found and fixed by this run: `/ueba/overview` failed with ClickHouse `ILLEGAL_AGGREGATION` (`max(ts) AS ts` read by its own WHERE). Fixed in `backend/api/src/routes/ueba.js`; verified with a run row present.

- Python UEBA engine on the same scratch ClickHouse as `siem_ai`: baselines computed (7), `new_login_source` flagged a planted login from a never-seen address, `failed_login_burst` correctly refused to judge without a baseline, shadow mode wrote 0 rows to `siem.alerts`, and the API served the result. The data was synthetic rows inserted by hand into the scratch database (labelled SCRATCH, `synthetic=1`).
- Bug found and fixed by this run: `ueba.py` CLI (`init-baselines`, `run-once`) connected with `database="default"` and failed every write with `UNKNOWN_TABLE`; now `siem`. The in-service scheduler was not affected.

## Not verified
Real ClickHouse 26.10 behaviour of the newer migrations beyond `clickhouse local` checks, real Ollama, real Windows/macOS agents, live Kubernetes, and HA.

## Agent 1.6.0 (auditd reader, Phase 3b)
Optional and off by default. Only after the server side of Phase 3a is live (an old ingest rejects `process` / `network.connection`). Install `backend/agent/auditd/kavach-edr.rules` with your config management, verify with `siem_agent.py --auditd-dump` on a lab host, then enable via profile `edr-linux`. Build and sign the 1.6.0 package with your own key. Details and limits: `docs/agent-auditd.md`. Verified on synthetic records only.

## Process tree (Phase 3c)
Apply migration 034, then rebuild **api** and **frontend** (no agent change). The pages are read-only. Without exit events (`include_exit`) a recycled pid cannot be detected: the page says so. Details and limits: `docs/process-tree.md`. Verified on a scratch ClickHouse only.

## Linux EDR rule pack (Phase 3d)
A file, not an image: nothing to build or migrate. After Phase 3a/3b are live and some hosts report process events, import `backend/rulepacks/kavach-edr-linux.json` in **Rules & Decoders > Import…** (admin). All rules arrive as drafts. Preview each on stored events, enable the high-confidence ones first. Details and known noise: [edr-detection-pack.md](edr-detection-pack.md). Rollback: disable or delete the imported rules (history is kept).

## Response channel, server side (Phase 3e-2)
Off by default and without effect until the signer exists (3e-4). Apply migration 035 (rollback deletes the command record: export it first). Rebuild **ingest**, **api** and the migrate image. Optional database user `siem_signer` (`CH_SIGNER_PASSWORD`, or `grants/response_commands.grant.sql` on an external ClickHouse). New settings: ingest `INGEST_SIGNER_TOKEN` (32+ characters); API `SIGNER_URL`, `SIGNER_TOKEN`, `RESPONSE_DISPATCH_ENABLED=false`. The new permission `dispatch_response` is held by super_admin only. Details: [response-channel-design.md](response-channel-design.md).

## Host responder and the endpoint topic (Phase 3e-3)
**Before rolling out ingest/processor:** run `scripts/kafka-topics.sh` (idempotent) so the topic `siem-raw-endpoint` exists. It carries `process`, `network.connection` and `response.result`; **without the topic process telemetry could not be ingested at all** (a routing gap fixed in this step, see responder.md). Rebuild **ingest**, **processor** and the schema-carrying images (backend). The responder itself is installed only on hosts you choose: [responder.md](responder.md). Nothing enables it by default.

## Response channel: console and signer (Phase 3e-4)
Everything is opt-in and **off by default**: `RESPONSE_DISPATCH_ENABLED` is `false` in both the API (`siem-config`) and the signer (`signer-config`), and the new console buttons only appear for a person with `dispatch_response` (super_admin) on an approved host-triage action. Order: (1) create the Kafka topic **siem-raw-endpoint** on the external Kafka; (2) migration 035 + `grants/response_commands.grant.sql` (user `siem_signer`, read-only); (3) generate the signing key (`genkey.py`), create the Secrets `signer-key` and `siem-signer`, enable encryption at rest for Secrets; (4) build and push **kavach-signer**, rebuild kavach-api, kavach-backend and the frontend; (5) roll out api/ingest/processor, then `WITH_SIGNER=1 ./deploy.sh`; (6) only then switch both dispatch settings on, and install a responder on a few non-critical hosts. Apply the signer's network policy with the others (and regenerate `networkpolicies.filled.yaml`). Details and the safe-order steps: [k8s/kavach/README.md](../k8s/kavach/README.md) ("Response channel"), [response-channel-design.md](response-channel-design.md), [responder.md](responder.md).
