-- 015: Threat intelligence feed management (docs/threat-intel.md).
--   ioc_feed.expires_ts   when an indicator stops matching (the processor ignores it afterwards). 1970-01-01 = never expires. UTC, so the comparison does not depend on the server time zone.
--   ioc_feed.reference    optional link to the indicator's source report. Stored and shown, NEVER fetched by the application.
--   ioc_feed_status       written ONLY by the API (siem_api). One row per feed (newest `updated` wins): the outcome of the last import attempt, how many indicators were accepted and rejected,
--                         the last error (a message, never the uploaded content), who imported it and the last time an import succeeded. Freshness itself still comes from ioc_feed.feed_ts.
-- Idempotent. Rollback: db/clickhouse/rollback/015_threat_intel.down.sql (outside migrations/, never applied by the runner).
ALTER TABLE siem.ioc_feed ADD COLUMN IF NOT EXISTS expires_ts DateTime('UTC') DEFAULT toDateTime(0, 'UTC');
ALTER TABLE siem.ioc_feed ADD COLUMN IF NOT EXISTS reference String DEFAULT '';

CREATE TABLE IF NOT EXISTS siem.ioc_feed_status
(
    feed          LowCardinality(String),
    status        LowCardinality(String),            -- ok | partial | failed | removed
    last_attempt  DateTime64(3, 'UTC'),
    last_success  DateTime64(3, 'UTC'),              -- 1970-01-01 until the first successful import
    accepted      UInt32,                            -- indicators written by the last attempt
    rejected      UInt32,                            -- indicators the last attempt refused (invalid or unsupported)
    removed_items UInt32,                            -- indicators withdrawn by a replace import
    last_error    String,                            -- the reason for `failed` / `partial`; never the content of the upload
    source        String,                            -- free text the importer typed: where this data came from
    format        LowCardinality(String),            -- json | csv | text
    imported_by   String,
    updated       DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY feed;
