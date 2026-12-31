-- 013: UEBA (user and entity behaviour analytics), docs/ueba.md.
--   ueba_baselines        written ONLY by the ai service (siem_ai). Per entity and metric, the behaviour summary the detections compare against: window, sample sizes, quality, statistics.
--   ueba_findings         written ONLY by the ai service. One row per finding (newest ts wins): what was observed, the baseline, score components, evidence event ids. NOT a verdict.
--   ueba_runs             written ONLY by the ai service. One row per detection run: what it looked at, how many entities had too little data, how fresh the data was.
--   ueba_finding_status   written ONLY by the API (siem_api). Lifecycle (new / in_progress / resolved / escalated / ...) and assignment; append-only, newest wins.
--   ueba_feedback         written ONLY by the API. The analyst's verdict on a finding; append-only. Only `expected_activity` has an effect (a bounded, expiring suppression).
--   ueba_suppressions     written ONLY by the API. What an analyst declared expected, until when, by whom and why. Read by the detections; removable, never silently permanent.
-- Idempotent. Retention follows UEBA_RETENTION_DAYS at migration time ({{UEBA_RETENTION_DAYS}}, default 90); change it later with ALTER TABLE ... MODIFY TTL.
-- Rollback: db/clickhouse/rollback/013_ueba.down.sql (outside migrations/, never applied by the runner).
CREATE TABLE IF NOT EXISTS siem.ueba_baselines
(
    detection     LowCardinality(String),      -- failed_login_burst | new_login_source | unusual_login_hour | rare_process | privilege_activity_spike
    entity_id     String,                      -- user:alice@<asset_id> | user:alice | host:<asset_id>
    entity_type   LowCardinality(String),      -- user | host
    asset_id      String,
    user          String,
    window_start  DateTime64(3, 'UTC'),
    window_end    DateTime64(3, 'UTC'),
    window_days   UInt16,
    samples       UInt32,                      -- the unit of the detection (buckets with telemetry / logins / process snapshots)
    events        UInt32,                      -- matching events inside the window
    active_days   UInt16,                      -- distinct days with matching activity (or telemetry for rate baselines)
    quality       LowCardinality(String),      -- sufficient | low_volume | cold_start | unpredictable | no_telemetry
    stats         String CODEC(ZSTD(3)),       -- JSON: per-detection statistics (cells, known values, histograms); never raw log text
    config_hash   String,                      -- the settings it was built with: a changed setting rebuilds it
    version       UInt16,
    computed_at   DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(computed_at)
ORDER BY (detection, entity_id)
TTL toDateTime(computed_at) + INTERVAL {{UEBA_RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.ueba_findings
(
    finding_id     String,                     -- deterministic: the same behaviour in the same period is ONE finding (re-detections update it)
    ts             DateTime64(3, 'UTC'),
    first_seen     DateTime64(3, 'UTC'),
    detection      LowCardinality(String),
    entity_id      String,
    entity_type    LowCardinality(String),
    asset_id       String,
    hostname       String,
    user           String,
    window_start   DateTime64(3, 'UTC'),
    window_end     DateTime64(3, 'UTC'),
    score          UInt8,                      -- 0..100, the weighted sum of the components below: an ordering value, not a probability
    severity       LowCardinality(String),     -- low | medium | high (an anomaly is never 'critical' on its own)
    confidence     LowCardinality(String),     -- low | medium | high: how much data the baseline had, not how likely harm is
    title          String,
    reason         String,                     -- the plain-language explanation shown to the analyst
    observed       String CODEC(ZSTD(3)),      -- JSON: what happened in the window
    baseline       String CODEC(ZSTD(3)),      -- JSON: what that entity normally does (and how well that is known)
    components     String CODEC(ZSTD(3)),      -- JSON: [{name, value, weight, contribution, explanation}]
    evidence_ids   Array(String),              -- source event ids (at most 20)
    evidence_kind  LowCardinality(String),     -- events | process_snapshot
    mitre_ids      Array(String),
    mode           LowCardinality(String),     -- shadow | alerts
    alert_state    LowCardinality(String),     -- '' | would_alert | alerted | <reason it did not alert>
    alert_id       String,
    detector       String,                     -- ueba/1
    synthetic      UInt8
)
ENGINE = ReplacingMergeTree(ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (finding_id)
TTL toDateTime(ts) + INTERVAL {{UEBA_RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.ueba_runs
(
    run_id        String,
    ts            DateTime64(3, 'UTC'),
    detection     LowCardinality(String),
    kind          LowCardinality(String),      -- detect | baseline
    status        LowCardinality(String),      -- ok | error | skipped_locked | skipped_disabled | waiting_schema | no_data
    candidates    UInt32,                      -- entities with activity in the window
    evaluated     UInt32,                      -- of those, with a usable baseline
    insufficient  UInt32,                      -- of those, WITHOUT one (cold start, low volume, no telemetry): never reported as normal
    suppressed    UInt32,
    findings      UInt32,
    telemetry_stale UInt32,                    -- assets whose heartbeat was missing in the window (their silence is not "normal")
    data_through  DateTime64(3, 'UTC'),        -- the newest data this run covered
    duration_ms   UInt32,
    error         String,
    detail        String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (detection, ts)
TTL toDateTime(ts) + INTERVAL {{UEBA_RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.ueba_finding_status
(
    finding_id  String,
    status      LowCardinality(String),        -- new | investigating | escalated | false_positive | resolved | expected
    assignee    String,
    note        String,
    updated_by  String,
    updated_ts  DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY finding_id
TTL toDateTime(updated_ts) + INTERVAL {{UEBA_RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.ueba_feedback
(
    feedback_id String,
    finding_id  String,
    detection   LowCardinality(String),
    verdict     LowCardinality(String),        -- expected_activity | false_positive | escalate | needs_info
    note        String,
    created_by  String,
    created_ts  DateTime64(3, 'UTC')
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(created_ts)
ORDER BY (finding_id, created_ts)
TTL toDateTime(created_ts) + INTERVAL 730 DAY;

CREATE TABLE IF NOT EXISTS siem.ueba_suppressions
(
    suppression_id String,
    detection      LowCardinality(String),
    entity_id      String,
    match_key      String,                     -- what is declared expected: a source address (/24), a process name, or '*' (the whole detection for this entity)
    finding_id     String,
    note           String,
    created_by     String,
    created_ts     DateTime64(3, 'UTC'),
    expires_ts     DateTime64(3, 'UTC'),
    removed        UInt8,
    updated_ts     DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY suppression_id
TTL toDateTime(updated_ts) + INTERVAL 730 DAY;
