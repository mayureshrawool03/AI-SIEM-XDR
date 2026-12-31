-- AI alert path (docs/ai-detection.md). One row per decision the alert policy took about an AI finding: alerted, would_alert (shadow mode: the alert that WOULD have
-- been raised), or the reason there is none (suppressed_duplicate, rate_limited, below_score, low_confidence, has_warnings, cold_start, alert_write_failed).
-- It is the audit trail and the evaluation data for "how many alerts would AI mode create, and why were the others held back". siem.alerts itself is NOT changed:
-- AI alerts use the existing columns (source = 'ai-detector', rule_id = 'ai-<category>', groups include 'ai_generated', provenance in `context`).
-- Rollback: db/clickhouse/rollback/007_ai_alerts.down.sql (kept outside migrations/ so the migration runner never applies it).
CREATE TABLE IF NOT EXISTS siem.ai_alert_log
(
    finding_id     String,
    ts             DateTime64(3, 'UTC'),
    asset_id       String,
    decision       LowCardinality(String),
    reason         String,
    alert_id       String,                       -- set only when decision = 'alerted'
    level          UInt8,                        -- the level the policy computed (0 when no alert was possible)
    risk_score     UInt8,
    confidence     LowCardinality(String),
    mode           LowCardinality(String),       -- shadow | alerts
    category       LowCardinality(String),
    synthetic      UInt8
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, ts)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;
