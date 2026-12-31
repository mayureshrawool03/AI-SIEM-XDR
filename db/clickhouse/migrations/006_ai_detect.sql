-- AI anomaly detection (advisory, shadow mode). These tables are written ONLY by the ai worker (user siem_ai) and, for reviews, by the API.
-- Nothing here is ever copied into siem.alerts, and nothing in the platform acts on these rows.

-- One row per finding the model reported for an asset window. Deterministic finding_id: a re-run of the same window overwrites (newest ts wins).
CREATE TABLE IF NOT EXISTS siem.ai_findings
(
    finding_id       String,
    ts               DateTime64(3, 'UTC'),
    asset_id         String,
    hostname         String,
    window_start     DateTime64(3, 'UTC'),
    window_end       DateTime64(3, 'UTC'),
    anomaly_score    Float32,                      -- statistical stage, 0..1 (heuristic, not a probability)
    risk_score       UInt8,                        -- fused prioritisation score 0..100 (heuristic, not a probability)
    risk_band        LowCardinality(String),       -- low | medium | high | critical
    confidence       LowCardinality(String),       -- low | medium | high (model's, capped by validation)
    category         LowCardinality(String),
    title            String,
    explanation      String,
    mitre_ids        Array(String),
    evidence_refs    Array(String),                -- refs (E1.. / STATS) the finding cites; each was checked against the evidence package
    rule_alert_ids   Array(String),                -- rule-based alerts on the same asset inside the window (for comparison with the rules)
    mode             LowCardinality(String),       -- shadow
    model            String,
    model_digest     String,
    prompt_version   String,
    schema_version   String,
    evidence_hash    String,
    evidence         String CODEC(ZSTD(3)),
    refs             String,
    features         String CODEC(ZSTD(3)),
    result           String CODEC(ZSTD(3)),
    validation       String,
    sanitization     String,
    duration_ms      UInt32,
    synthetic        UInt8
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY finding_id
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

-- One row per analysed asset window, INCLUDING windows with no finding or too low a score to send to the model.
-- Needed to measure missed detections (what did the detector look at, and what did it decide?) and the cost of running it.
CREATE TABLE IF NOT EXISTS siem.ai_detect_scans
(
    scan_id          String,
    ts               DateTime64(3, 'UTC'),
    asset_id         String,
    window_start     DateTime64(3, 'UTC'),
    window_end       DateTime64(3, 'UTC'),
    window_events    UInt32,
    anomaly_score    Float32,
    cold_start       UInt8,
    outcome          LowCardinality(String),       -- below_threshold | deferred_budget | cooldown | suspicious | benign_likely | insufficient_evidence | invalid_response | model_error
    findings         UInt8,
    error_kind       LowCardinality(String),
    model            String,
    prompt_version   String,
    duration_ms      UInt32,
    synthetic        UInt8
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, ts)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

-- Analyst verdicts on findings. Latest row per finding wins. This is the ground truth used to measure false positives.
CREATE TABLE IF NOT EXISTS siem.ai_finding_reviews
(
    finding_id       String,
    verdict          LowCardinality(String),       -- true_positive | false_positive | needs_info
    note             String,
    reviewed_by      String,
    reviewed_ts      DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(reviewed_ts)
ORDER BY finding_id
TTL toDateTime(reviewed_ts) + INTERVAL 365 DAY;
