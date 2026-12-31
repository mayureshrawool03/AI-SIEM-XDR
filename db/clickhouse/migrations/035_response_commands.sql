-- Signed response commands (docs/response-channel-design.md, Phase 3e-2): the permanent RECORD of every command the signer signed and what became of it. The queue itself (what a responder fetches)
-- lives in ingest; this table is the audit trail the console reads. One row per command, the newest state wins. NO TTL on purpose: approvals and actions follow your compliance period, not the
-- endpoint-telemetry retention. `wire` is the signed command (it expires in 5 minutes and holds no secret); it is kept so a command that could not be queued can be queued again before it expires.
CREATE TABLE IF NOT EXISTS siem.response_commands
(
    cmd_id        String,
    action_id     String,
    asset_id      String,
    agent_id      String,                              -- the responder identity the command is for
    state         LowCardinality(String),              -- signed | queued | delivered | completed | failed | rejected | expired | no_result | push_failed
    reason        String,                              -- why a responder rejected it (a documented code), else empty
    detail        String,
    issued_ts     DateTime64(3, 'UTC'),
    not_after_ts  DateTime64(3, 'UTC'),
    requested_by  String,
    approved_by   String,
    dispatched_by String,
    key_id        String,
    wire          String,
    updated_ts    DateTime64(3, 'UTC'),
    synthetic     UInt8 DEFAULT 0
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY cmd_id;

ALTER TABLE siem.response_commands ADD INDEX IF NOT EXISTS idx_action action_id TYPE bloom_filter(0.01) GRANULARITY 4;
