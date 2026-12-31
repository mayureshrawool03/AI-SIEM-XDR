-- 018: Slack delivery outbox for incident alerts (docs/slack-notifications.md).
--   One row per (incident, event) message: dedupe_key is the idempotency key (`<incident_id>:raised` or `<incident_id>:u<n>`), so a retry or a restart can never create a second message.
--   Written ONLY by the AI service (siem_ai). Each state change appends a row with a newer updated_ts; the newest row wins (ReplacingMergeTree + FINAL).
--   status: pending (queued / waiting for a retry) | sending (an attempt is in flight) | sent (Slack confirmed) | dead (gave up after max attempts; needs an operator) | cancelled (no longer wanted)
--   payload is the rendered Slack message (already escaped and size-limited). It never contains the webhook URL or any secret.
CREATE TABLE IF NOT EXISTS siem.slack_outbox
(
    dedupe_key     String,
    incident_id    String,
    kind           LowCardinality(String),      -- raised | updated | test
    severity       LowCardinality(String),
    status         LowCardinality(String),
    attempts       UInt16,
    next_attempt_ts DateTime64(3, 'UTC'),
    last_error     String,
    http_status    UInt16,
    payload        String CODEC(ZSTD(3)),
    created_ts     DateTime64(3, 'UTC'),
    sent_ts        DateTime64(3, 'UTC'),
    updated_ts     DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY dedupe_key
TTL toDateTime(created_ts) + INTERVAL 90 DAY;
