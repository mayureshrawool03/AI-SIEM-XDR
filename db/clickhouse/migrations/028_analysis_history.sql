-- 028: AI Analysis workspace (docs/ai-analysis.md). The deterministic views (server posture, lateral movement, most targetable hosts) are computed from stored data each time;
--   this table keeps only what people and the model did: a requested analysis, its validated output, a failure, a review, feedback and an export. Written ONLY by the API (siem_api).
--   Append-only: nothing is updated or deleted, the newest row of a kind wins. Idempotent. No TTL: it is an audit record like siem.recommendation_actions.
--   Without it the views still work; requesting or saving an analysis is refused with a message naming this file.
CREATE TABLE IF NOT EXISTS siem.analysis_history
(
    event_id    String,
    subject     String,                          -- what was analysed: host:<asset_id> | path:<id> | target:<asset_id> | range:<range>
    ts          DateTime64(3, 'UTC'),
    user        String,
    role        LowCardinality(String),
    action      LowCardinality(String),          -- requested | generated | failed | review | feedback | exported
    note        String,
    data        String CODEC(ZSTD(3))            -- JSON: job id and evidence hash, the validated AI output, the review verdict, or the export format
)
ENGINE = MergeTree
ORDER BY (subject, ts);
