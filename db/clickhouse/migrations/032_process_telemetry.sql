-- Endpoint process and connection telemetry (docs/process-telemetry.md): what endpoint sensors (auditd, Sysmon, osquery) report about processes and the network connections they open.
-- Each record is ALSO stored as a normal row in siem.events (family 'process' / 'network.connection'), so Threat Hunting, custom and correlation rules and the ECS views see it;
-- these tables keep the typed fields that process-tree and ancestry queries need. Volume is high: retention is its own setting (ENDPOINT_RETENTION_DAYS, default 30).
-- Delivery is at-least-once, so both tables replace rows with the same event_id.
CREATE TABLE IF NOT EXISTS siem.process_events
(
    event_id       String,
    ts             DateTime64(3, 'UTC'),
    ingest_ts      DateTime64(3, 'UTC'),
    asset_id       String,
    hostname       String,
    agent_id       String,
    action         LowCardinality(String),         -- start | end
    pid            UInt32,
    ppid           UInt32,
    process_guid   String,                         -- the sensor's own process id (Sysmon ProcessGuid); empty when the sensor has none
    parent_guid    String,
    name           String,
    exe            String,
    cmdline        String CODEC(ZSTD(3)),          -- secrets redacted by the agent and again by the processor
    cwd            String,
    user           String,
    uid            UInt32 DEFAULT 4294967295,      -- 4294967295 = not reported
    auid           UInt32 DEFAULT 4294967295,      -- Linux audit login uid: who originally logged in, even after su / sudo
    login_user     String,
    sha256         String,
    parent_name    String,
    parent_exe     String,
    parent_cmdline String CODEC(ZSTD(3)),
    session        String,
    tty            String,
    integrity      String,
    exit_code      Int32 DEFAULT -1,
    source         LowCardinality(String),         -- auditd | sysmon | osquery | ebpf | other
    source_ref     String,                         -- the sensor's own record id (for auditd: audit(seconds.millis:serial))
    severity       UInt8,
    rule_id        String,
    synthetic      UInt8,
    INDEX idx_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_pguid parent_guid TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_sha sha256 TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_name name TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_cmd cmdline TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingest_ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, ts, pid, event_id)
TTL toDateTime(ts) + INTERVAL {{ENDPOINT_RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.network_events
(
    event_id     String,
    ts           DateTime64(3, 'UTC'),
    ingest_ts    DateTime64(3, 'UTC'),
    asset_id     String,
    hostname     String,
    agent_id     String,
    action       LowCardinality(String),           -- connect | accept | close
    direction    LowCardinality(String),           -- outbound | inbound | unknown
    proto        LowCardinality(String),
    src_ip       String,
    src_port     UInt16,
    dst_ip       String,
    dst_port     UInt16,
    pid          UInt32,
    process_guid String,
    name         String,
    exe          String,
    user         String,
    source       LowCardinality(String),
    source_ref   String,
    severity     UInt8,
    rule_id      String,
    synthetic    UInt8,
    INDEX idx_src src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingest_ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, ts, event_id)
TTL toDateTime(ts) + INTERVAL {{ENDPOINT_RETENTION_DAYS}} DAY;
