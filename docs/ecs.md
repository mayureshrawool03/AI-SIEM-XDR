# ECS mapping (Phase 2e)

Status 2026-11-27: **built and tested; not deployed.** Your stored events and alerts, presented under **Elastic Common Schema (ECS) 8.17.0** field names, for tools and queries that speak ECS (Elastic, Sentinel-style normalisation, Grafana, exports to other systems).

## What it is, and what it is not
* **Additive.** Nothing stored changes. ECS is presented through two ClickHouse **views**, `siem.events_ecs` and `siem.alerts_ecs` (migration 031). Existing pages, rules, detection and storage are untouched.
* **One source of truth.** `backend/schemas/ecs_mapping.json` says which stored value becomes which ECS field. The views are **generated** from it (`python -m siemcommon.ecsmap sql`), and a test fails if the committed migration and the spec disagree.
* **Honest.** An ECS field is produced only when the record really has the value; otherwise it is absent (never an empty string or a guess). A value that is not a valid IP address is not a `source.ip`. Where ECS has no honest `event.category` (for example Docker container lifecycle) none is set. What is not mapped, and why, is listed in the spec and shown in the console.
* **Not a claim about third parties.** "ECS-compatible" here means: field names, types, array-ness and the allowed values of `event.category`, `event.type`, `event.outcome` and `event.kind` are checked against the official ECS 8.17.0 definition. It does not mean any particular product has been tested to ingest the output.

## Where to see it
* Console **ECS Mapping** (Server management): every field, where it comes from, the classification table, what is not mapped and why, and an export form.
* The **event / alert page** has an "ECS view" block (and Copy / Download ECS JSON).
* SQL: `SELECT * FROM siem.events_ecs WHERE `host.name` = 'x'` (backtick-quote the dotted names). Read-only, with your own privileges.
* API (read only, permission `read`): `GET /api/ecs/schema`, `GET /api/ecs/event?index=events|alerts&id=` (add `&download=1` for an audited file), `GET /api/ecs/export?index&range&asset&family&rule&limit` (NDJSON, one nested document per line, newest first, at most **10,000** documents and **7 days**; every export and download is written to the audit log).
* `event.original` (the redacted raw record) is only included for callers who may read raw logs (permission `raw_logs`): a viewer gets everything else and is told why.

## What is mapped (summary; the console and the spec have the full list)
| ECS | From | Notes |
|---|---|---|
| `@timestamp`, `event.ingested`, `event.id`, `ecs.version`, `event.kind` | `ts`, `ingest_ts`, `event_id`/`alert_id`, constants | alerts have `event.kind = alert` |
| `event.category` / `event.type` / `event.outcome` | classification table | FIM changes, authentication success/failure, package, process, configuration, Kubernetes API verbs |
| `event.action`, `event.code` | FIM change, Kubernetes verb, container action, Windows event id | per family |
| `host.*`, `agent.*`, `user.name`, `process.name` | asset, agent, user, process columns | |
| `source.ip`, `destination.ip`, `source.port`, `destination.port`, `network.transport` | address columns (validated), decoded ports, connection events | |
| `file.path/name/directory/size/mode/owner`, `file.hash.sha256` | FIM `data` (new, else old for deleted files) | |
| `container.*`, `orchestrator.*`, `http.response.status_code` | container and Kubernetes `data` | |
| `rule.id`, `rule.name`, `tags` | the rule that matched; rule groups (+ compliance tags on alerts) | |
| `threat.framework/technique.id/subtechnique.id/tactic.name` | ATT&CK ids split into technique / sub-technique; tactic names | tactic ids are not stored, so not emitted |
| `related.ip`, `related.user`, `related.hosts` | derived | |
| `kavach.*` | `family`, `asset_kind`, `schema_version`, `location`, `synthetic` | custom fields, outside the ECS namespaces |

## How correctness is checked
* `backend/schemas/ecs_subset.json`: the part of the **official** ECS definition the mapping uses (type, array-ness, allowed values), made by `scripts/ecs-snapshot.py` from `ecs_flat.yml` with the source URL and **sha256** recorded. To move to another ECS version: download that version's `ecs_flat.yml` into its own empty directory, run the script with `--version`, fix what `python -m siemcommon.ecsmap check` reports, regenerate migration 031.
* `siemcommon.ecsmap.validate` checks the spec against that snapshot, against the **real table columns** (parsed from migration 001), and against the **documented `data` paths** (`custom_rules.DATA_FIELDS`); it refuses unknown fields, wrong array-ness or types, forbidden category/type/outcome values, undocumented data paths, two sources for one field in one family, a field that is also the parent of another, and a stored column that is neither mapped nor explained.
* Tests: `backend/tests/test_ecs_mapping.py` (43; every validator rule is proven to fire; migration == generator output), `backend/api/test/ecs.test.cjs` (10), `frontend/test/ecs.test.cjs` (5). Live, scratch ClickHouse only: `backend/tests/ecs_checks.py` (30 checks: one realistic row per family plus hostile rows, exact expected values, and which fields must be absent; **7 deliberate spec mistakes were all caught**), `backend/tests/ecs_e2e.py` (26 HTTP checks as administrator and viewer), `frontend/test/live/ecs_browser.cjs` (20 checks in real Chrome).

## Deployment
Apply `db/clickhouse/migrations/031_ecs_views.sql` and then `033_ecs_views_endpoint.sql` (the views are re-created in order, so the last one wins; rollback of 033 restores the 031 views, rollback of 031 drops only the two views). A spec change is always a NEW numbered migration. No new grant is needed on a standard install (`siem_api` already has `SELECT` on `siem.*`; on a hand-granted ClickHouse give it `SELECT` on the two views). Rebuild the **api** image (`backend/Dockerfile.api` and `backend/api/Dockerfile` now copy `ecs_mapping.json` and `ecs_subset.json` into `/app/schemas`; without them the schema endpoint answers `schema_missing` and the rest of the API is unaffected) and the **frontend** image. Without migration 031 the ECS routes answer 503 `migration_required`, the event page says the ECS view is unavailable, and the rest of the page is complete.

## Limits (said plainly)
* Views are computed when read: no extra storage, but a large export over a wide range is slower than a plain read, so exports are capped (10,000 documents, 7 days).
* Only fields with a real source are mapped; many ECS fields (`url.*`, `dns.*`, `winlog.*`, cloud fields ...) have no stored source yet. Migration 033 adds `process.pid/parent.*/entity_id/executable/command_line/hash.sha256/exit_code`, `network.direction` and the connection ports from the endpoint telemetry of Phase 3 (docs/process-telemetry.md); records only have them once a sensor reports them.
* Decoded log fields other than ports, package lists, container mounts and similar `data` are not flattened into ECS.
* Searching Threat Hunting by ECS names is not built; use the views in SQL or export the documents.
* Not verified: ingestion of the exported NDJSON by any specific product; your production data (the checks use fixtures shaped like what the processor stores); a deployed image or cluster.
