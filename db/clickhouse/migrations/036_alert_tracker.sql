-- 036: auditable alert tracker (docs/alert-tracker.md). One tracker record per alert, an append-only hash-chained history, and the Jira link / outbox / health.
--  alert_tracker         written ONLY by the AI service (siem_ai): an immutable copy of the alert and its evidence references, taken when the alert is first tracked. siem.alerts itself is never changed.
--  alert_tracker_events  append-only history (siem_ai for system / Jira events, siem_api for analyst actions). Nothing is updated or deleted. Each row carries prev_hash and hash (a chain per alert),
--                        so an edited, removed or re-ordered row is detectable (docs/alert-tracker.md, "Tamper evidence").
--  alert_jira            the Jira issue linked to an alert, its last observed Jira status and the sync state. A link is NOT a handling state.
--  jira_outbox           Jira operations waiting to be sent (create / transition / comment) with idempotency keys, retries and a visible dead / unsupported state.
--  jira_sync_state       one row: integration health (state, last success, consecutive failures, why it is off).
-- Retention: NO automatic expiry unless TRACKER_RETENTION_DAYS > 0 when migrations are applied (then alert_tracker and alert_tracker_events expire after that many days). audit_log keeps its own 365 days.
-- Rollback: db/clickhouse/rollback/036_alert_tracker.down.sql (outside migrations/, never applied by the runner).
CREATE TABLE IF NOT EXISTS siem.alert_tracker
(
    alert_id      String,
    created_ts    DateTime64(3, 'UTC'),
    alert_ts      DateTime64(3, 'UTC'),
    source        LowCardinality(String),
    rule_id       String,
    level         UInt8,
    severity      LowCardinality(String),           -- band derived from level by the same thresholds as alerts_hourly_mv: >=13 critical, >=10 high, >=7 medium, else low
    description   String,
    asset_id      String,
    hostname      String,
    agent_id      String,
    user          String,
    src_ip        String,
    dst_ip        String,
    process       String,
    location      String,
    mitre_ids     Array(String),
    event_ids     Array(String),
    full_log      String CODEC(ZSTD(3)),             -- copy, cut at 8 KB
    context       String CODEC(ZSTD(3)),             -- copy, cut at 8 KB
    snapshot_hash String
)
ENGINE = ReplacingMergeTree(created_ts)
ORDER BY alert_id
{{TRACKER_TTL_ALERT}};

CREATE TABLE IF NOT EXISTS siem.alert_tracker_events
(
    event_id   String,
    alert_id   String,
    seq        UInt32,                               -- 1, 2, 3 ... per alert; the chain order
    ts         DateTime64(3, 'UTC'),
    actor      String,
    actor_type LowCardinality(String),               -- user | system | jira
    role       LowCardinality(String),
    action     LowCardinality(String),               -- tracked | acknowledge | review | action | note | assign | set_due | request_close | reject_close | close | reopen | jira_dispatch | jira_linked | jira_status_observed | jira_sync_dead
    from_state LowCardinality(String),
    to_state   LowCardinality(String),
    reason     LowCardinality(String),
    note       String,
    data       String,                               -- JSON text, kept exactly as written (it is part of the hash)
    prev_hash  String,
    hash       String
)
ENGINE = MergeTree
ORDER BY (alert_id, seq)
{{TRACKER_TTL_EVENTS}};

CREATE TABLE IF NOT EXISTS siem.alert_jira
(
    alert_id         String,
    issue_key        String,
    issue_url        String,
    sync_state       LowCardinality(String),         -- synced | error
    jira_status      String,                         -- last status observed in Jira ('' = not observed yet)
    jira_done        UInt8,                          -- Jira shows the issue as done: a FLAG for the operator, never a closure of the alert
    last_error       String,
    last_poll_ts     DateTime64(3, 'UTC'),
    linked_ts        DateTime64(3, 'UTC'),
    updated_ts       DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY alert_id;

CREATE TABLE IF NOT EXISTS siem.jira_outbox
(
    dedupe_key      String,                          -- <alert_id>:create | <alert_id>:t<seq> | <alert_id>:c<seq>: unique per operation, so a retry or a restart never queues a second one
    alert_id        String,
    kind            LowCardinality(String),          -- create | transition | comment
    status          LowCardinality(String),          -- pending | sending | sent | dead | unsupported | skipped | cancelled
    attempts        UInt16,
    next_attempt_ts DateTime64(3, 'UTC'),
    last_error      String,
    http_status     UInt16,
    payload         String CODEC(ZSTD(3)),           -- what to send (no credentials, ever)
    created_ts      DateTime64(3, 'UTC'),
    sent_ts         DateTime64(3, 'UTC'),
    updated_ts      DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY dedupe_key;

CREATE TABLE IF NOT EXISTS siem.jira_sync_state
(
    sync_key             String,
    state                LowCardinality(String),     -- disabled | unconfigured | ok | degraded | auth_failed
    detail               String,                     -- why, in words; never a credential or an address with a credential
    last_success_ts      DateTime64(3, 'UTC'),
    last_attempt_ts      DateTime64(3, 'UTC'),
    consecutive_failures UInt32,
    paused_until         DateTime64(3, 'UTC'),
    updated_ts           DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY sync_key;
