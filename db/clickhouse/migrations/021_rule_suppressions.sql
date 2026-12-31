-- 021: rule suppressions with a mandatory expiry (docs/suppressions.md).
--   A suppression stops the PROCESSOR from raising an ALERT when rule_id matches AND every scope field that is set (asset_id, user, src_ip) matches. The underlying EVENT is still stored, tagged with the
--   rule group `suppressed:<suppression_id>`, so a suppressed detection can still be found in Threat Hunting and counted on the review page.
--   Latest row per suppression_id wins; removing a suppression inserts a new row with status = 'removed'. Written ONLY by the API (siem_api); read by the processor (siem_processor, SELECT only).
--   expires_ts is required (the API refuses a suppression without one and caps it); a row past expires_ts no longer suppresses anything.
CREATE TABLE IF NOT EXISTS siem.rule_suppressions
(
    suppression_id String,
    rule_id        String,
    asset_id       String,
    user           String,
    src_ip         String,
    reason         String,
    created_by     String,
    created_ts     DateTime64(3, 'UTC'),
    expires_ts     DateTime64(3, 'UTC'),
    status         LowCardinality(String),          -- active | removed
    removed_by     String,
    removed_reason String,
    removed_ts     DateTime64(3, 'UTC'),
    updated_ts     DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY suppression_id;
