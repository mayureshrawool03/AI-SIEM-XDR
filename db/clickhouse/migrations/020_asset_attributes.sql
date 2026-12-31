-- 020: asset criticality and ownership (docs/assets.md).
--   One row per asset_id, latest updated_ts wins (ReplacingMergeTree). Written ONLY by the API (siem_api) when an administrator edits a host; every change is also in the audit log with before/after.
--   Read by the API (host list, host view, incident view) and by the incident engine (siem_ai, SELECT only), which uses criticality as a bounded factor on incident PRIORITY (never on severity or confidence).
--   criticality: low | normal | high | critical     environment: production | staging | development | test | '' (not set)
CREATE TABLE IF NOT EXISTS siem.asset_attributes
(
    asset_id    String,
    criticality LowCardinality(String),
    environment LowCardinality(String),
    owner       String,
    tags        Array(String),
    note        String,
    updated_by  String,
    updated_ts  DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY asset_id;
