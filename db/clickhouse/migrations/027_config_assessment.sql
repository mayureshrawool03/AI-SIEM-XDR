-- 027: server configuration results and retrieved official documentation (docs/configuration-assessment.md).
--   host_config_checks  every server check result, including passes: a later pass is what verifies a fix. Written by the writer from the processor's decisions.
--   guidance_sources    the text of official documentation pages an analyst asked to retrieve (allow-listed sites only). Written ONLY by the API. Contains no host data.
--   Idempotent. Rollback: db/clickhouse/rollback/027_config_assessment.down.sql
CREATE TABLE IF NOT EXISTS siem.host_config_checks
(
    asset_id   String,
    hostname   String,
    check_id   LowCardinality(String),
    ts         DateTime64(3, 'UTC'),
    scan_id    String,
    platform   LowCardinality(String),        -- linux | windows
    os_name    String,
    os_id      LowCardinality(String),
    os_version String,
    status     LowCardinality(String),        -- pass | fail | not_evaluated
    severity   LowCardinality(String),
    title      String,
    setting    String,
    observed   String,
    expected   String,
    source     String,
    note       String,
    synthetic  UInt8
)
ENGINE = ReplacingMergeTree(ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, check_id, ts)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.guidance_sources
(
    url           String,
    retrieved_ts  DateTime64(3, 'UTC'),
    status        LowCardinality(String),     -- ok | failed
    final_url     String,
    title         String,
    updated       String,                     -- a date the page or server states, or empty
    updated_basis LowCardinality(String),     -- page | http_header | ''
    content_hash  String,
    body          String CODEC(ZSTD(3)),      -- plain text, sanitised and size limited
    error         String,
    requested_by  String
)
ENGINE = MergeTree
ORDER BY (url, retrieved_ts)
TTL toDateTime(retrieved_ts) + INTERVAL 180 DAY;
