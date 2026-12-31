-- Sensor and tamper health (Phase 3f, docs/sensor-health.md).
-- 1) what the agent's endpoint sensors (auditd) said in the latest heartbeat: a whitelisted, bounded JSON text (health.clean_sensors). Empty = the agent reported none; nothing is filled in.
ALTER TABLE siem.agent_status ADD COLUMN IF NOT EXISTS sensors String AFTER metrics;

-- 2) what CHANGED between one heartbeat of a host and the next: sensor stopped or lost its rules, restart, version change, a second identity on the same host name, a wrong clock. One row per
-- CHANGE (not per heartbeat), so it stays small; it is the timeline the console shows and the evidence of an alert. Every row is also stored as an events row (family agent.health).
-- Deterministic event_id: a heartbeat delivered twice produces the same row, collapsed by ReplacingMergeTree. Kept like events (RETENTION_DAYS), because it is a record of what the platform saw.
CREATE TABLE IF NOT EXISTS siem.agent_health_events
(
    event_id    String,
    ts          DateTime64(3, 'UTC'),            -- the time of the heartbeat that revealed the change (the agent's own clock)
    ingest_ts   DateTime64(3, 'UTC'),
    asset_id    String,
    hostname    String,
    agent_id    String,
    kind        LowCardinality(String),          -- agent_restarted | agent_restart_loop | agent_version_changed | agent_version_downgrade | agent_identity_overlap | clock_ahead | clock_behind | clock_ok | sensor_state_changed | sensor_recovered | sensor_lagging | sensor_skipped_records | audit_stopped | audit_rules_missing | audit_started
    severity    LowCardinality(String),          -- info | warning | error
    confidence  LowCardinality(String),          -- observed (the platform saw it change) | indicator (cause cannot be told from here)
    title       String,
    detail      String,                          -- JSON, what was compared and the honest caveat
    alerted     UInt8,                           -- 1 when an alert was raised for it (alerts mode only)
    synthetic   UInt8 DEFAULT 0
)
ENGINE = ReplacingMergeTree(ingest_ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, ts, event_id)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

ALTER TABLE siem.agent_health_events ADD INDEX IF NOT EXISTS idx_kind kind TYPE set(32) GRANULARITY 4;
