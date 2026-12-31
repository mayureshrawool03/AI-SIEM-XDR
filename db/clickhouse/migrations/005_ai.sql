-- AI analysis layer (advisory only). Jobs form a queue (latest row per job_id wins); reports hold the validated structured assessment
-- together with the exact sanitised evidence that was sent to the local model.
CREATE TABLE IF NOT EXISTS siem.ai_jobs
(
    job_id           String,
    group_key        String,
    anchor_alert_id  String,
    asset_id         String,
    hostname         String,
    rule_id          String,
    description      String,
    level            UInt8,
    alert_count      UInt32,
    state_key        String,
    status           LowCardinality(String),   -- pending | running | completed | failed
    priority         UInt8,
    trigger          LowCardinality(String),   -- auto | manual
    requested_by     String,
    attempts         UInt8,
    next_attempt_ts  DateTime64(3, 'UTC'),
    locked_until     DateTime64(3, 'UTC'),
    error_kind       LowCardinality(String),
    error            String,
    prompt_version   String,
    schema_version   String,
    created_ts       DateTime64(3, 'UTC'),
    updated_ts       DateTime64(3, 'UTC'),
    synthetic        UInt8
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY job_id
TTL toDateTime(created_ts) + INTERVAL 90 DAY;

CREATE TABLE IF NOT EXISTS siem.ai_reports
(
    report_id        String,
    group_key        String,
    anchor_alert_id  String,
    asset_id         String,
    hostname         String,
    rule_id          String,
    description      String,
    level            UInt8,
    alert_count      UInt32,
    state_key        String,
    ts               DateTime64(3, 'UTC'),
    trigger          LowCardinality(String),
    model            String,
    model_digest     String,
    prompt_version   String,
    schema_version   String,
    evidence_hash    String,
    evidence         String CODEC(ZSTD(3)),
    refs             String,
    sanitization     String,
    result           String CODEC(ZSTD(3)),
    validation       String,
    disagreement     String,
    duration_ms      UInt32,
    prompt_tokens    UInt32,
    output_tokens    UInt32,
    synthetic        UInt8
)
ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (group_key, ts)
TTL toDateTime(ts) + INTERVAL 180 DAY;
