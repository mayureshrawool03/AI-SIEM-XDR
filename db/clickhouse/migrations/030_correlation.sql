-- Correlation engine (docs/correlation.md): run history + findings. The RULES live in siem.detection_rules (migration 026) with kind = 'correlation', so they get its
-- versioning, activation and audit trail unchanged. The correlator service is the only writer of these tables.

-- One row per rule per tick: what was read, what was found, how long it took, and why it failed. The console reads this to show that correlation is REALLY running.
CREATE TABLE IF NOT EXISTS siem.correlation_runs
(
    ts            DateTime64(3, 'UTC'),
    rule_uid      String,
    version       UInt32,
    status        LowCardinality(String),         -- ok | no_data | error
    mode          LowCardinality(String),         -- shadow | alerts
    alerts_read   UInt32,
    events_read   UInt32,
    `groups`      UInt32,
    chains        UInt32,                         -- complete chains found in the window (before de-duplication)
    new_findings  UInt32,
    raised        UInt32,
    suppressed    UInt32,
    rate_limited  UInt32,
    pending       UInt32,                         -- complete except that an absent step's wait has not elapsed yet
    truncated     UInt32,
    duration_ms   UInt32,
    data_through  DateTime64(3, 'UTC'),
    error         String
)
ENGINE = MergeTree
ORDER BY (rule_uid, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY;

-- One row per chain found. finding_id is the deterministic chain key, so a re-read of the same data rewrites the same row (ReplacingMergeTree) and never adds a second.
CREATE TABLE IF NOT EXISTS siem.correlation_findings
(
    finding_id     String,
    rule_uid       String,
    version        UInt32,
    rule_id        String,                         -- the rule_id its alert carries: sx-cor-<hex>
    name           String,
    severity       UInt8,
    group_key      String,                         -- canonical JSON of the entity the chain belongs to
    start_ts       DateTime64(3, 'UTC'),
    end_ts         DateTime64(3, 'UTC'),
    first_seen     DateTime64(3, 'UTC'),
    updated        DateTime64(3, 'UTC'),
    mode           LowCardinality(String),
    alert_state    LowCardinality(String),         -- shadow | raised | suppressed | rate_limited
    alert_id       String,
    suppression_id String,
    hosts          Array(String),
    users          Array(String),
    src_ips        Array(String),
    alert_ids      Array(String),                  -- the alerts that formed the chain
    event_ids      Array(String),                  -- the events behind them (and event steps)
    mitre          Array(String),
    steps          String CODEC(ZSTD(3)),          -- JSON: per step id, count, first/last time, evidence ids
    context        String CODEC(ZSTD(3)),
    synthetic      UInt8,
    INDEX idx_rule rule_uid TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY (rule_uid, finding_id)
TTL toDateTime(end_ts) + INTERVAL {{RETENTION_DAYS}} DAY;
