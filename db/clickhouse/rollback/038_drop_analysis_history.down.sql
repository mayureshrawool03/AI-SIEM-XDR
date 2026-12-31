-- Reverses 038: recreates siem.analysis_history EMPTY, with the structure migration 028 gave it. The rows dropped by 038 are NOT restored (restore them from a backup or an export taken before 038).
-- The AI Analysis workspace code is not part of this version of KAVACH, so a rollback of the schema alone brings back no page. Also run grants/analysis_history.grant.sql if you restore that code.
CREATE TABLE IF NOT EXISTS siem.analysis_history
(
    event_id    String,
    subject     String,
    ts          DateTime64(3, 'UTC'),
    user        String,
    role        LowCardinality(String),
    action      LowCardinality(String),
    note        String,
    data        String CODEC(ZSTD(3))
)
ENGINE = MergeTree
ORDER BY (subject, ts);
