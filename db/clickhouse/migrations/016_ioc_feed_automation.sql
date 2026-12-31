-- 016: automatic threat-intelligence feed sync (docs/threat-intel.md). Requires migration 015.
--   ioc_feed_sources    written ONLY by the API (siem_api): the feeds an administrator configured for automatic download. Newest `updated` wins; `removed` = 1 stops syncing (the indicators stay
--                       until the feed is removed). A credential is NEVER stored here: `auth_env` is only the NAME of an environment variable of the feeds-worker (set from a Kubernetes secret).
--   ioc_sync_requests   written ONLY by the API: "sync now" requests. The worker runs a feed when a request is newer than its last attempt.
--   ioc_feed_imports    written ONLY by the feeds-worker (siem_feeds): one row per automatic attempt (running, then the outcome): counts, bytes, validators, content hash, message. This is the history
--                       the schedule, the backoff and the version number are derived from.
--   ioc_feed_status     (migration 015) gains next_run, mode (manual | auto), version, consecutive_failures and content_sha, written by both the API (manual upload) and the worker.
-- Idempotent. Rollback: db/clickhouse/rollback/016_ioc_feed_automation.down.sql (outside migrations/, never applied by the runner).
CREATE TABLE IF NOT EXISTS siem.ioc_feed_sources
(
    feed               LowCardinality(String),
    url                String,
    format             LowCardinality(String),           -- json | csv | text
    ioc_type           LowCardinality(String),           -- auto | ip | domain | hash (a plain list may hold only one kind)
    enabled            UInt8,
    interval_h         UInt16,                           -- hours between refreshes (1 - 720)
    replace_mode       UInt8,                            -- 1: indicators the feed no longer lists are withdrawn
    default_confidence UInt8,
    expire_days        UInt16,                           -- 0 = indicators do not expire; otherwise each import renews them for this many days
    tags               Array(String),
    description        String,
    auth_env           String,                           -- NAME of the worker environment variable that holds the credential ('' = none); never the credential
    auth_header        LowCardinality(String),
    removed            UInt8,
    created_by         String,
    created            DateTime64(3, 'UTC'),
    updated_by         String,
    updated            DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY feed;

CREATE TABLE IF NOT EXISTS siem.ioc_sync_requests
(
    request_id   String,
    feed         LowCardinality(String),
    requested_by String,
    requested_at DateTime64(3, 'UTC')
)
ENGINE = MergeTree
ORDER BY (feed, requested_at)
TTL toDateTime(requested_at) + INTERVAL 30 DAY;

CREATE TABLE IF NOT EXISTS siem.ioc_feed_imports
(
    feed          LowCardinality(String),
    started       DateTime64(3, 'UTC'),
    finished      DateTime64(3, 'UTC'),
    status        LowCardinality(String),               -- running | ok | partial | not_modified | failed
    trigger       LowCardinality(String),               -- schedule | retry | manual
    accepted      UInt32,
    rejected      UInt32,
    withdrawn     UInt32,
    bytes         UInt64,
    etag          String,
    last_modified String,
    content_sha   String,
    version       UInt32,                               -- counts the imports that changed the feed's content
    message       String,
    instance      String
)
ENGINE = MergeTree
ORDER BY (feed, started)
TTL toDateTime(started) + INTERVAL 180 DAY;

ALTER TABLE siem.ioc_feed_status ADD COLUMN IF NOT EXISTS next_run DateTime('UTC') DEFAULT toDateTime(0, 'UTC');
ALTER TABLE siem.ioc_feed_status ADD COLUMN IF NOT EXISTS mode LowCardinality(String) DEFAULT 'manual';
ALTER TABLE siem.ioc_feed_status ADD COLUMN IF NOT EXISTS version UInt32 DEFAULT 0;
ALTER TABLE siem.ioc_feed_status ADD COLUMN IF NOT EXISTS consecutive_failures UInt16 DEFAULT 0;
ALTER TABLE siem.ioc_feed_status ADD COLUMN IF NOT EXISTS content_sha String DEFAULT '';
