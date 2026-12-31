-- Response action requests with approval workflow. The platform records authorisation and outcome; it does not execute actions.
-- Latest row per action_id wins (every state change inserts a full new row).
CREATE TABLE IF NOT EXISTS siem.response_actions
(
    action_id        String,
    created_ts       DateTime64(3, 'UTC'),
    updated_ts       DateTime64(3, 'UTC'),
    alert_id         String,
    investigation_id String,
    asset_id         String,
    hostname         String,
    action           LowCardinality(String),
    target           String,
    impact           LowCardinality(String),
    status           LowCardinality(String),
    requested_by     String,
    reason           String,
    decided_by       String,
    decision_note    String,
    completed_by     String,
    outcome_note     String,
    synthetic        UInt8
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY action_id;
