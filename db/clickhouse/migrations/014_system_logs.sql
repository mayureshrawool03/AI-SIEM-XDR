-- System logs (docs/system-logs.md): normalised operating-system log records and per-source collection health.
-- {{SYSLOG_RETENTION_DAYS}} is substituted by siemcommon.migrate (default 30, clamped to 7..3650). Statements end with a semicolon at end of line. No semicolons in comments.

-- One row per system-log record (Windows System/Security events, Linux journald / syslog / auth files, macOS unified log). The same record also lands in siem.events,
-- so every existing rule, detection and hunt keeps working; this table adds the typed columns the System Logs page filters on.
CREATE TABLE IF NOT EXISTS siem.system_logs
(
    event_id      String,
    ts            DateTime64(3, 'UTC'),                -- ORIGINAL event time when the source gave one, else the collection time (see ts_source)
    collected_ts  DateTime64(3, 'UTC'),                -- when the agent read it
    ingest_ts     DateTime64(3, 'UTC'),                -- when the pipeline stored it (ingest_ts - ts is the ingestion lag)
    ts_source     LowCardinality(String),              -- original | collected | clock_skew (an original time in the future was replaced)
    tz_offset_min Int16,
    asset_id      String,
    hostname      String,
    agent_id      String,
    os            LowCardinality(String),              -- linux | windows | macos | other
    source        LowCardinality(String),              -- journald | syslog | auth | windows_system | windows_security | macos_security | macos_system
    channel       String,                              -- file path, Windows channel, unified-log subsystem or journal
    level         UInt8,                               -- syslog severity 0 emerg .. 7 debug, 255 = not stated by the source
    severity      UInt8,                               -- detection level (0-15) when a rule matched, else 0
    event_code    String,                              -- Windows event id; empty elsewhere
    user          String,
    process       String,
    pid           String,
    src_ip        String,
    unit          String,
    message       String CODEC(ZSTD(3)),               -- redacted
    raw           String CODEC(ZSTD(3)),               -- redacted original line / record
    raw_ref       String,                              -- journal cursor, file:inode:offset or channel:record id: where the original lives on the host
    rule_id       String,
    truncated     UInt8,
    synthetic     UInt8,
    INDEX idx_msg message TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX idx_user user TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_code event_code TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_os os TYPE set(8) GRANULARITY 4,
    INDEX idx_src source TYPE set(16) GRANULARITY 4,
    INDEX idx_level level TYPE minmax GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingest_ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (toStartOfHour(ts), asset_id, source, ts, event_id)
TTL toDateTime(ts) + INTERVAL {{SYSLOG_RETENTION_DAYS}} DAY;

-- What each agent says about each of its system-log sources, newest report wins. This is what separates "no events" from "nothing is being collected".
CREATE TABLE IF NOT EXISTS siem.log_source_health
(
    asset_id       String,
    source         String,                             -- the agent's source id: journald, file:/var/log/auth.log, windows:Security, macos:unified_system ...
    hostname       String,
    agent_id       String,
    os             LowCardinality(String),
    category       LowCardinality(String),             -- the system_logs.source value this source produces
    channel        String,
    state          LowCardinality(String),             -- ok | limited | disabled | unsupported | not_found | permission_denied | error
    detail         String,
    events         UInt64,                             -- events read since the agent started
    parse_failures UInt64,
    last_event_ts  DateTime64(3, 'UTC'),               -- epoch when none yet
    last_poll_ts   DateTime64(3, 'UTC'),
    reported_ts    DateTime64(3, 'UTC'),
    synthetic      UInt8
)
ENGINE = ReplacingMergeTree(reported_ts)
ORDER BY (asset_id, source)
TTL toDateTime(reported_ts) + INTERVAL 30 DAY;
