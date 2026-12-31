-- 011: import status of the vulnerability data feeds (CVE advisories and package indexes), one row per import ATTEMPT.
-- Written by backend/services/feeds/feedctl.py; read by the console to tell "current", "stale", "failed" and "never imported" apart.
-- Apply by hand on an external ClickHouse (see db/README.md); the local docker-compose `migrate` service applies it automatically.
CREATE TABLE IF NOT EXISTS siem.feed_imports
(
    import_id       String,
    feed            String,                      -- 'osv:Debian:12' (CVE advisories) | 'index:debian:12' (package index)
    kind            LowCardinality(String),      -- 'cve' | 'package_index'
    source          String,                      -- what was fetched, e.g. the OSV bucket URL or the mirror base URL
    source_ref      String,                      -- detail: file name, suites/components/architectures
    started         DateTime,
    finished        DateTime,
    status          LowCardinality(String),      -- 'ok' | 'partial' | 'failed' | 'not_modified'
    records         UInt32,                      -- rows written
    skipped         UInt32,                      -- records that cannot be stated exactly (see docs) or were withdrawn
    errors          UInt32,                      -- malformed records / failed fetches
    feed_version    String,                      -- HTTP ETag of the upstream file (used for conditional requests)
    feed_timestamp  DateTime,                    -- upstream Last-Modified (1970-01-01 when unknown)
    message         String
)
ENGINE = MergeTree
ORDER BY (feed, finished)
TTL finished + INTERVAL 365 DAY;
