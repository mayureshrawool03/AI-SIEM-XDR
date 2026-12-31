-- 029: AI detection run history (docs/ai-detection.md). One row per detector scan (a "tick"), written by the ai service (user siem_ai) so that the status page survives a restart:
--   when the detector last ran, what it did, and why it did less than it could (model unreachable, history still building, nothing to scan).
--   The detector's in-memory counters are lost on every restart; this table is not. Nothing reads it to decide anything: it is a record.
--   Idempotent. 90-day TTL (a fixed number, so no placeholder to replace on an externally managed ClickHouse).
--   Without it the detector still works; the status page then reports "last run unknown" and says which migration is missing.
CREATE TABLE IF NOT EXISTS siem.ai_detect_runs
(
    run_id            String,
    ts                DateTime64(3, 'UTC'),          -- when the scan started
    finished_ts       DateTime64(3, 'UTC'),
    mode              LowCardinality(String),        -- shadow | alerts
    model             String,
    outcome           LowCardinality(String),        -- ok | idle | partial | model_unavailable | error
    candidates        UInt32,                        -- hosts with enough events in the scan window
    scans             UInt32,                        -- host windows recorded in siem.ai_detect_scans
    model_calls       UInt32,
    findings          UInt32,
    below_threshold   UInt32,
    cold_start        UInt32,                        -- windows of hosts whose history is still too short
    deferred          UInt32,                        -- above the score threshold but not sent to the model (budget or model unavailable)
    model_errors      UInt32,
    invalid_responses UInt32,
    deduplicated      UInt32,                        -- findings not stored because the same behaviour was already reported for an overlapping window
    error_kind        LowCardinality(String),
    error             String,
    duration_ms       UInt32
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY ts
TTL toDateTime(ts) + INTERVAL 90 DAY;
