-- Incidents: alerts from every source grouped by shared entities and time, with versioned analyses and an append-only analyst action log.
--  incidents          written ONLY by the AI service's correlation engine (siem_ai). One row per version; the newest updated_ts wins.
--  incident_members   the alerts that make up each incident (a bounded copy of what the analyst needs: no raw log text).
--  incident_analyses  optional model assessments, one row per run, with model / prompt versions and the validation result.
--  incident_actions   written ONLY by the API (siem_api): every analyst review / correction / dismissal / escalation / feedback. Never updated or deleted.
CREATE TABLE IF NOT EXISTS siem.incidents
(
    incident_id     String,
    created_ts      DateTime64(3, 'UTC'),
    updated_ts      DateTime64(3, 'UTC'),
    first_ts        DateTime64(3, 'UTC'),
    last_ts         DateTime64(3, 'UTC'),
    title           String,
    severity        LowCardinality(String),         -- low | medium | high | critical (system assessment)
    risk_score      UInt8,                          -- ordering value 0-100, a heuristic, not a probability
    confidence      LowCardinality(String),         -- low | medium | high
    confidence_score UInt8,
    stage           String,                         -- furthest ATT&CK tactic observed through rule mappings ('' when none)
    alert_count     UInt32,                         -- distinct alerts in the incident
    detail          String CODEC(ZSTD(3)),          -- JSON: entities, categories, detections, tactics, rule ids, reasons, thresholds, feedback factor, deterministic guidance
    evidence_hash   String,
    merged_into     String,                         -- non-empty: this incident was merged into another and should not be shown
    alert_state     LowCardinality(String),         -- none | raised | updated
    alert_ts        DateTime64(3, 'UTC'),
    alert_severity  LowCardinality(String),
    alert_confidence LowCardinality(String),
    alert_updates   UInt16,
    synthetic       UInt8
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY incident_id;

CREATE TABLE IF NOT EXISTS siem.incident_members
(
    incident_id String,
    alert_id    String,
    ts          DateTime64(3, 'UTC'),
    rule_id     String,
    level       UInt8,
    source      LowCardinality(String),
    categories  Array(String),
    asset_id    String,
    hostname    String,
    user        String,
    src_ip      String,
    dst_ip      String,
    process     String,
    description String,
    mitre_ids   Array(String),
    mitre_tactics Array(String),
    event_ids   Array(String),
    added_ts    DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(added_ts)
ORDER BY (incident_id, alert_id);

CREATE TABLE IF NOT EXISTS siem.incident_analyses
(
    analysis_id    String,
    incident_id    String,
    analysis_ts    DateTime64(3, 'UTC'),
    status         LowCardinality(String),          -- ok | invalid | unavailable | failed
    model          String,
    prompt_version String,
    schema_version String,
    evidence_hash  String,
    evidence_refs  String CODEC(ZSTD(3)),           -- JSON: ref (E1..) -> alert id, so every citation is traceable
    result         String CODEC(ZSTD(3)),           -- JSON of the validated model output ('' when none)
    validation     String,                          -- JSON: errors, dropped items, warnings
    duration_ms    UInt32,
    error          String
)
ENGINE = MergeTree
ORDER BY (incident_id, analysis_ts);

CREATE TABLE IF NOT EXISTS siem.incident_actions
(
    action_id   String,
    incident_id String,
    ts          DateTime64(3, 'UTC'),
    user        String,
    role        LowCardinality(String),
    action      LowCardinality(String),             -- review | correct | dismiss | escalate | resolve | reopen | note | feedback
    new_status  LowCardinality(String),             -- '' when the action does not change the status
    reason      LowCardinality(String),             -- dismiss reasons: benign | false_positive | duplicate | accepted_risk ; feedback: useful | not_useful | wrong
    note        String,
    data        String                              -- JSON: for correct, the corrected fields; for feedback, which part of the analysis
)
ENGINE = MergeTree
ORDER BY (incident_id, ts);
