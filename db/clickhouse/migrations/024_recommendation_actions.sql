-- 024: Recommendations (README "Recommendations"). The recommendations themselves are computed from stored data; this table keeps only what people did with them:
--   status changes (new | in_progress | resolved | dismissed), saved AI analyses and response requests. Written ONLY by the API (siem_api); append-only, newest status wins.
--   Idempotent. No TTL: it is a record of decisions, like siem.incident_actions. Rollback: db/clickhouse/rollback/024_recommendation_actions.down.sql
--   Without this table the Recommendations page still lists recommendations; changing a status or saving an AI analysis is refused with a message naming this file.
CREATE TABLE IF NOT EXISTS siem.recommendation_actions
(
    event_id    String,
    rec_id      String,                          -- stable id computed from the category and its key
    ts          DateTime64(3, 'UTC'),
    user        String,
    role        LowCardinality(String),
    action      LowCardinality(String),          -- status | ai_requested | ai_analysis | ai_failed | response_request
    new_status  LowCardinality(String),          -- '' when the action does not change the status
    note        String,
    data        String CODEC(ZSTD(3))            -- JSON: what the status referred to, the validated AI output, or the response action id
)
ENGINE = MergeTree
ORDER BY (rec_id, ts);
