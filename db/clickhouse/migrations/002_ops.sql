-- Operational tables: dead letters (from the DLQ topic) and pipeline counters.
CREATE TABLE IF NOT EXISTS siem.dead_letters
(
    received_at DateTime64(3, 'UTC'),
    reason      String,
    agent_id    String,
    node        String,
    raw         String CODEC(ZSTD(3))
)
ENGINE = MergeTree PARTITION BY toYYYYMM(received_at) ORDER BY received_at
TTL toDateTime(received_at) + INTERVAL 30 DAY;
