-- Analyst-approved listening ports. asset_id '*' = approved on every asset. Latest row per key wins (removed=1 revokes).
CREATE TABLE IF NOT EXISTS siem.port_policy
(
    asset_id     String,
    proto        LowCardinality(String),
    port         UInt16,
    reason       String,
    created_by   String,
    created_ts   DateTime64(3, 'UTC'),
    removed      UInt8
)
ENGINE = ReplacingMergeTree(created_ts)
ORDER BY (asset_id, proto, port);
