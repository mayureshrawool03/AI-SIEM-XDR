-- 025: Slack notifications for findings (README "Slack notifications for findings"). Needs migration 018 (siem.slack_outbox), which stays the delivery record.
--   slack_settings       what an administrator chose in the console: on/off, severity, categories, cooldown. Append-only; the newest row is in force. Written ONLY by the API (siem_api).
--                        It never holds the webhook or any other secret: those stay in the AI service's secret.
--   slack_finding_state  what has been seen and notified, one row per finding id (newest wins). It is what stops the same finding being posted again. Written ONLY by the AI service.
--                        No TTL on purpose: forgetting a finding would post it again.
--   Idempotent. Rollback: db/clickhouse/rollback/025_slack_findings.down.sql
CREATE TABLE IF NOT EXISTS siem.slack_settings
(
    ts          DateTime64(3, 'UTC'),
    updated_by  String,
    data        String                  -- JSON: enabled, min_severity, categories, cooldown_hours, max_per_hour, notify_updates, epoch
)
ENGINE = MergeTree
ORDER BY ts;

CREATE TABLE IF NOT EXISTS siem.slack_finding_state
(
    finding_id       String,            -- the stable recommendation id (incidents: one per incident id); 'category:<name>' marks a category whose existing findings were recorded
    epoch            String,            -- changes each time notifications are switched on, so what appeared while off is recorded again instead of posted all at once
    category         LowCardinality(String),
    severity         LowCardinality(String),
    outcome          LowCardinality(String),      -- baseline | notified | not_selected | closed | category
    notify_count     UInt16,
    snapshot         String CODEC(ZSTD(3)),       -- JSON: severity, hosts and users at the last notification (or first sight)
    first_seen_ts    DateTime64(3, 'UTC'),
    last_notified_ts DateTime64(3, 'UTC'),
    updated_ts       DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY finding_id;
