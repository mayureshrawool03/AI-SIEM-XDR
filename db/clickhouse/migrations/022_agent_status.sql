-- 022: what each agent says about itself in its latest heartbeat (Host Overview, docs: README.md "Host Overview").
--   One row per asset_id, latest reported_ts wins. Written ONLY by the writer from the processor's output; read by the API.
--   Every value is the agent's own report. An empty value or has_* = 0 means the agent did not send it: nothing is filled in.
--   OPTIONAL for ingestion: while this table or its grant is missing, the writer drops these rows and keeps ingesting everything else.
CREATE TABLE IF NOT EXISTS siem.agent_status
(
    asset_id       String,
    agent_id       String,
    agent_version  String,
    agent_runtime  String,
    agent_type     LowCardinality(String),
    collector      LowCardinality(String),
    os_family      LowCardinality(String),
    os_arch        LowCardinality(String),
    has_uptime     UInt8,
    uptime_s       UInt64,
    has_collectors UInt8,
    collectors     Array(String),
    stats          String,
    has_tls        UInt8,
    tls_enabled    UInt8,
    agent_ts       DateTime64(3, 'UTC'),
    reported_ts    DateTime64(3, 'UTC'),
    synthetic      UInt8
)
ENGINE = ReplacingMergeTree(reported_ts)
ORDER BY asset_id
TTL toDateTime(reported_ts) + INTERVAL 30 DAY;
