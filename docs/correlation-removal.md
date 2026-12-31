# Removal of the Correlation feature

Removed from the application: the **Correlation** page (`#/correlation`) and its navigation entry, the `/correlation/*` API (status, findings, finding, AI explanation),
the `correlation` rule kind on the Rules page (editor, validation, preview, "New correlation rule"), the `correlator` service
(`backend/services/correlator`, its Dockerfile, compose service, k8s manifest, network policy, `WITH_CORRELATOR` in `deploy.sh`),
the AI gateway's `kind=correlation` explanation (`correlation_llm.py`), the `siem_correlator` user creation and grants in the migrate service,
`CH_CORRELATOR_PASSWORD` / `CORRELATION_*` settings, and the feature's tests.

## Kept (not part of this feature)
* **Incident correlation** (`backend/services/ai/incidents.py`, `incident_engine.py`, the Incidents pages, Slack incident alerts): a different engine that groups alerts. Docs and UI text that say "correlation engine" mean this one.
* **Wazuh rule correlation** (`if_matched_*`, `frequency`, `timeframe`) in the processor and the built-in ruleset.
* **Security Events > "Correlation review signals"** (`/soc/correlations`, `so.correlation`): independent SOC panel.
* **Migration 030** and its rollback file stay in `db/clickhouse/` so the migration history is unchanged. On a fresh install it still creates two empty tables, `siem.correlation_runs` and `siem.correlation_findings`, which nothing uses.
* **`siem.detection_rules` rows with kind=correlation**: the Rules API hides them and the processor skips them (`rule_store.py`). Nothing runs them.
* **Alerts with `source = 'correlation'` / `rule_id sx-cor-*`** already in `siem.alerts`, and the `correlation` value in the ECS mapping, so history still maps. 
* The shared AI suggestions panel keeps its (now unused) `manual` mode.

## Operator steps (nothing was run against any database or cluster)
1. Deploy rebuilt **api, ui, ai, processor** (and backend) images. Remove the running correlator: `kubectl -n kavach delete deploy/correlator configmap/correlator-config secret/siem-correlator`
   and `kubectl -n kavach delete networkpolicy correlator` (k8s), or `docker compose rm -sf correlator` (compose; the profile no longer exists).
2. Remove `CH_CORRELATOR_PASSWORD` and any `CORRELATION_*` lines from your real `.env` (harmless if left).
3. Optional, destructive: `db/clickhouse/cleanup/030_correlation_removal.sql` (back up first; reversible only by re-applying migration 030 and restoring the backup).
   Until then the `siem_correlator` user keeps its grants.
