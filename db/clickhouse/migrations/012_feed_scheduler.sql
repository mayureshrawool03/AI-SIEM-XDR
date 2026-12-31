-- 012: tables for the automatic vulnerability-data importer (the `feeds-worker` service, backend/services/feeds/scheduler.py).
-- Apply by hand on an external ClickHouse (see db/README.md); the local docker-compose `migrate` service applies it automatically. Idempotent.

-- Lease ledger used to keep ONE importer running across several worker instances (backend/services/common/siemcommon/joblock.py).
-- Append-only: a claim, a renewal and a release are each a row. The holder is the live claim with the earliest `claimed_at`.
CREATE TABLE IF NOT EXISTS siem.job_locks
(
    name        String,
    owner       String,
    claimed_at  DateTime64(3, 'UTC'),
    updated     DateTime64(3, 'UTC'),
    expires_at  DateTime('UTC'),
    released    UInt8
)
ENGINE = MergeTree
ORDER BY (name, owner, updated)
TTL toDateTime(updated) + INTERVAL 7 DAY;

-- Liveness of the importer workers: one row per instance, newest `heartbeat` wins. The console reads this to say whether automatic import is running.
CREATE TABLE IF NOT EXISTS siem.feed_scheduler
(
    instance    String,
    state       LowCardinality(String),      -- 'idle' | 'running' | 'waiting_schema' | 'error' | 'disabled'
    detail      String,
    started     DateTime('UTC'),
    heartbeat   DateTime('UTC'),
    next_run    DateTime('UTC'),             -- 1970-01-01 when unknown
    enabled     UInt8,
    tick_s      UInt32
)
ENGINE = ReplacingMergeTree(heartbeat)
ORDER BY instance
TTL heartbeat + INTERVAL 30 DAY;
