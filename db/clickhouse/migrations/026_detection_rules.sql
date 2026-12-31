-- 026: console-managed detection rules (docs/detection-rules.md).
--   detection_rules is append-only: every create, edit, import, enable, disable and delete is a NEW row, so it is both the rule store and the change history (who, when, what).
--   The newest row per rule_uid is the rule's current state. The processor runs `active_version` only while status = 'enabled', so a later edit waits until a person activates it.
--   rule_uid: wazuh:<id> (managed Wazuh rule), custom:<hex> (custom rule), wazuh:<id> with kind 'vendored' (a switch that turns a built-in rule off or back on).
--   Written ONLY by the API (siem_api). Read by the processor (siem_processor, SELECT only). No TTL. Rollback: db/clickhouse/rollback/026_detection_rules.down.sql
--   Without these tables built-in detection is unaffected and the Rules page says the migration is needed.
CREATE TABLE IF NOT EXISTS siem.detection_rules
(
    rule_uid       String,
    version        UInt32,                          -- content version: 1, 2, 3 ...
    revision       UInt32,                          -- change number of this rule (every row)
    kind           LowCardinality(String),          -- wazuh | custom | vendored
    rule_id        String,                          -- the rule_id its alerts carry: wazuh-<id> or sx-usr-<hex>
    name           String,
    level          UInt8,
    groups         Array(String),
    mitre          Array(String),
    folder         String,                          -- free label used to organise rules
    status         LowCardinality(String),          -- draft | enabled | disabled | deleted | builtin (built-in switched back on)
    active_version UInt32,                          -- the content version the processor runs while enabled (0 = none)
    content        String CODEC(ZSTD(3)),           -- Wazuh XML or custom-rule JSON of `version`
    compat         String CODEC(ZSTD(3)),           -- JSON: compatibility status, issues, parent references
    action         LowCardinality(String),          -- create | import | edit | enable | disable | delete | builtin_off | builtin_on
    note           String,
    actor          String,
    actor_role     LowCardinality(String),
    change_id      String,
    ts             DateTime64(3, 'UTC')
)
ENGINE = MergeTree
ORDER BY (rule_uid, revision, ts);

-- what each processor says it is really running, rewritten about once a minute
CREATE TABLE IF NOT EXISTS siem.rule_engine_status
(
    instance String,
    ts       DateTime64(3, 'UTC'),
    report   String CODEC(ZSTD(3))
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY instance
TTL toDateTime(ts) + INTERVAL 7 DAY;
