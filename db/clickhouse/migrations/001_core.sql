-- Core analytics schema. Applied once by siemcommon.migrate (checksum tracked).
-- {{RETENTION_DAYS}} is substituted from the environment (default 90).
-- Statements are separated by a semicolon at end of line. Keep semicolons out of comments.

CREATE DATABASE IF NOT EXISTS siem;

-- Normalised events of every family. Delivery is at-least-once, event_id is deterministic,
-- ReplacingMergeTree collapses duplicates on merge (see docs/kafka.md for the dedup layers).
CREATE TABLE IF NOT EXISTS siem.events
(
    event_id        String,
    ts              DateTime64(3, 'UTC'),
    ingest_ts       DateTime64(3, 'UTC'),
    schema_version  LowCardinality(String),
    family          LowCardinality(String),
    asset_id        String,
    hostname        String,
    asset_kind      LowCardinality(String),
    agent_id        String,
    agent_version   LowCardinality(String),
    collector       LowCardinality(String),
    synthetic       UInt8,
    severity        UInt8,
    rule_id         String,
    rule_description String,
    rule_groups     Array(String),
    mitre_ids       Array(String),
    mitre_tactics   Array(String),
    user            String,
    src_ip          String,
    dst_ip          String,
    process         String,
    location        String,
    decoder         LowCardinality(String),
    message         String CODEC(ZSTD(3)),
    data            String CODEC(ZSTD(3)),
    raw             String CODEC(ZSTD(3)),
    INDEX idx_msg message TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX idx_src src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user user TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_rule rule_id TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingest_ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (family, asset_id, ts, event_id)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.alerts
(
    alert_id        String,
    ts              DateTime64(3, 'UTC'),
    ingest_ts       DateTime64(3, 'UTC'),
    source          LowCardinality(String),
    rule_id         String,
    level           UInt8,
    description     String,
    groups          Array(String),
    compliance      Array(String),
    mitre_ids       Array(String),
    mitre_tactics   Array(String),
    asset_id        String,
    hostname        String,
    agent_id        String,
    user            String,
    src_ip          String,
    dst_ip          String,
    process         String,
    location        String,
    event_ids       Array(String),
    full_log        String CODEC(ZSTD(3)),
    context         String CODEC(ZSTD(3)),
    synthetic       UInt8,
    INDEX idx_src src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_desc description TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingest_ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, rule_id, ts, alert_id)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.alert_status
(
    alert_id    String,
    status      LowCardinality(String),
    assignee    String,
    note        String,
    updated_by  String,
    updated_ts  DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY alert_id;

CREATE TABLE IF NOT EXISTS siem.investigations
(
    investigation_id String,
    title            String,
    status           LowCardinality(String),
    severity         UInt8,
    created_by       String,
    created_ts       DateTime64(3, 'UTC'),
    updated_by       String,
    updated_ts       DateTime64(3, 'UTC'),
    alert_ids        Array(String),
    event_ids        Array(String),
    notes            String
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY investigation_id;

CREATE TABLE IF NOT EXISTS siem.fim_events
(
    event_id     String,
    ts           DateTime64(3, 'UTC'),
    ingest_ts    DateTime64(3, 'UTC'),
    asset_id     String,
    hostname     String,
    path         String,
    dir          String,
    change_type  LowCardinality(String),
    is_baseline  UInt8,
    old_sha256   String,
    new_sha256   String,
    old_size     Int64,
    new_size     Int64,
    old_mode     String,
    new_mode     String,
    old_owner    String,
    new_owner    String,
    file_mtime   Int64,
    user         String,
    process      String,
    attribution  LowCardinality(String),
    severity     UInt8,
    rule_id      String,
    synthetic    UInt8,
    INDEX idx_path path TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingest_ts)
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, path, ts, event_id)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

-- Current baseline per (asset, path): latest known state, fed by the materialised view below.
CREATE TABLE IF NOT EXISTS siem.fim_state
(
    asset_id     String,
    path         String,
    last_ts      DateTime64(3, 'UTC'),
    sha256       String,
    size         Int64,
    mode         String,
    owner        String,
    deleted      UInt8
)
ENGINE = ReplacingMergeTree(last_ts)
ORDER BY (asset_id, path);

CREATE MATERIALIZED VIEW IF NOT EXISTS siem.fim_state_mv TO siem.fim_state AS
SELECT asset_id, path,
       ts AS last_ts,
       if(change_type = 'deleted', old_sha256, new_sha256) AS sha256,
       if(change_type = 'deleted', old_size, new_size) AS size,
       if(change_type = 'deleted', old_mode, new_mode) AS mode,
       if(change_type = 'deleted', old_owner, new_owner) AS owner,
       toUInt8(change_type = 'deleted') AS deleted
FROM siem.fim_events;

CREATE TABLE IF NOT EXISTS siem.assets
(
    asset_id        String,
    hostname        SimpleAggregateFunction(anyLast, String),
    kind            SimpleAggregateFunction(anyLast, String),
    os_name         SimpleAggregateFunction(anyLast, String),
    os_version      SimpleAggregateFunction(anyLast, String),
    agent_id        SimpleAggregateFunction(anyLast, String),
    agent_version   SimpleAggregateFunction(anyLast, String),
    agent_runtime   SimpleAggregateFunction(anyLast, String),
    collector       SimpleAggregateFunction(anyLast, String),
    ips             SimpleAggregateFunction(anyLast, Array(String)),
    first_seen      SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
    last_seen       SimpleAggregateFunction(max, DateTime64(3, 'UTC')),
    last_inventory  SimpleAggregateFunction(max, DateTime64(3, 'UTC')),
    last_heartbeat  SimpleAggregateFunction(max, DateTime64(3, 'UTC')),
    synthetic       SimpleAggregateFunction(max, UInt8)
)
ENGINE = AggregatingMergeTree
ORDER BY asset_id;

CREATE TABLE IF NOT EXISTS siem.software_inventory
(
    asset_id     String,
    snapshot_id  String,
    ts           DateTime64(3, 'UTC'),
    name         String,
    version      String,
    arch         LowCardinality(String),
    vendor       String,
    source       LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, snapshot_id, name)
TTL toDateTime(ts) + INTERVAL 30 DAY;

CREATE TABLE IF NOT EXISTS siem.processes
(
    asset_id String, snapshot_id String, ts DateTime64(3, 'UTC'),
    pid UInt32, ppid UInt32, name String, exe String, user String, cmdline String
)
ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (asset_id, ts, pid)
TTL toDateTime(ts) + INTERVAL 7 DAY;

CREATE TABLE IF NOT EXISTS siem.connections
(
    asset_id String, snapshot_id String, ts DateTime64(3, 'UTC'),
    proto LowCardinality(String), local_ip String, local_port UInt16, remote_ip String, remote_port UInt16,
    state LowCardinality(String), pid UInt32, process String
)
ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (asset_id, ts, remote_ip)
TTL toDateTime(ts) + INTERVAL 7 DAY;

-- Vulnerability feed (loaded from a file or admin API) and detections.
CREATE TABLE IF NOT EXISTS siem.cve_feed
(
    cve_id        String,
    package       String,
    version_start String,
    version_end   String,
    fixed_version String,
    cvss          Float32,
    severity      LowCardinality(String),
    exploit_known UInt8,
    published     DateTime,
    source        LowCardinality(String),
    description   String,
    refs          Array(String),
    updated       DateTime DEFAULT now()
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY (package, cve_id, source);

CREATE TABLE IF NOT EXISTS siem.vuln_detections
(
    finding_id     String,
    ts             DateTime64(3, 'UTC'),
    cve_id         String,
    severity       LowCardinality(String),
    cvss           Float32,
    package        String,
    installed      String,
    fixed_version  String,
    asset_id       String,
    hostname       String,
    scope          LowCardinality(String),
    image          String,
    exploit_known  UInt8,
    patch_available UInt8,
    source         LowCardinality(String),
    source_ts      DateTime,
    description    String,
    refs           Array(String),
    synthetic      UInt8
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (asset_id, finding_id, ts)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.vuln_state
(
    finding_id     String,
    first_seen     SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
    last_seen      SimpleAggregateFunction(max, DateTime64(3, 'UTC')),
    cve_id         SimpleAggregateFunction(anyLast, String),
    severity       SimpleAggregateFunction(anyLast, String),
    cvss           SimpleAggregateFunction(anyLast, Float32),
    package        SimpleAggregateFunction(anyLast, String),
    installed      SimpleAggregateFunction(anyLast, String),
    fixed_version  SimpleAggregateFunction(anyLast, String),
    asset_id       String,
    hostname       SimpleAggregateFunction(anyLast, String),
    scope          SimpleAggregateFunction(anyLast, String),
    image          SimpleAggregateFunction(anyLast, String),
    exploit_known  SimpleAggregateFunction(anyLast, UInt8),
    patch_available SimpleAggregateFunction(anyLast, UInt8),
    source         SimpleAggregateFunction(anyLast, String),
    source_ts      SimpleAggregateFunction(anyLast, DateTime),
    description    SimpleAggregateFunction(anyLast, String),
    refs           SimpleAggregateFunction(anyLast, Array(String)),
    synthetic      SimpleAggregateFunction(max, UInt8)
)
ENGINE = AggregatingMergeTree
ORDER BY (asset_id, finding_id);

CREATE MATERIALIZED VIEW IF NOT EXISTS siem.vuln_state_mv TO siem.vuln_state AS
SELECT finding_id, ts AS first_seen, ts AS last_seen, cve_id, severity, cvss, package, installed, fixed_version,
       asset_id, hostname, scope, image, exploit_known, patch_available, source, source_ts, description, refs, synthetic
FROM siem.vuln_detections;

CREATE TABLE IF NOT EXISTS siem.finding_status
(
    finding_id  String,
    status      LowCardinality(String),
    note        String,
    updated_by  String,
    updated_ts  DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY finding_id;

-- Threat intelligence.
CREATE TABLE IF NOT EXISTS siem.ioc_feed
(
    ioc_type     LowCardinality(String),
    value        String,
    feed         LowCardinality(String),
    confidence   UInt8,
    tags         Array(String),
    description  String,
    feed_ts      DateTime,
    removed      UInt8 DEFAULT 0,
    updated      DateTime DEFAULT now()
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY (ioc_type, value, feed);

CREATE TABLE IF NOT EXISTS siem.ioc_allowlist
(
    ioc_type     LowCardinality(String),
    value        String,
    reason       String,
    created_by   String,
    created_ts   DateTime64(3, 'UTC'),
    removed      UInt8
)
ENGINE = ReplacingMergeTree(created_ts)
ORDER BY (ioc_type, value);

CREATE TABLE IF NOT EXISTS siem.ioc_matches
(
    match_id     String,
    ts           DateTime64(3, 'UTC'),
    ioc_type     LowCardinality(String),
    ioc_value    String,
    feed         LowCardinality(String),
    feed_ts      DateTime,
    confidence   UInt8,
    tags         Array(String),
    asset_id     String,
    hostname     String,
    event_id     String,
    field        String,
    evidence     String,
    severity     UInt8,
    synthetic    UInt8
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ioc_value, asset_id, ts, match_id)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

-- Containers and Kubernetes.
CREATE TABLE IF NOT EXISTS siem.container_images
(
    asset_id    String,
    image       String,
    registry    String,
    repository  String,
    tag         String,
    digest      String,
    size        Int64,
    pkg_count   UInt32,
    used_by     Array(String),
    ts          DateTime64(3, 'UTC'),
    synthetic   UInt8
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY (image, asset_id);

CREATE TABLE IF NOT EXISTS siem.containers
(
    asset_id     String,
    container_id String,
    name         String,
    image        String,
    state        LowCardinality(String),
    privileged   UInt8,
    user         String,
    run_as_root  UInt8,
    host_network UInt8,
    host_pid     UInt8,
    read_only    UInt8,
    cap_add      Array(String),
    mounts       Array(String),
    ts           DateTime64(3, 'UTC'),
    synthetic    UInt8
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY (asset_id, container_id);

CREATE TABLE IF NOT EXISTS siem.k8s_resources
(
    cluster         String,
    namespace       String,
    kind            LowCardinality(String),
    name            String,
    uid             String,
    labels          Map(String, String),
    images          Array(String),
    privileged      UInt8,
    host_network    UInt8,
    host_pid        UInt8,
    host_path       UInt8,
    run_as_root     UInt8,
    has_limits      UInt8,
    service_account String,
    node            String,
    replicas        Int32,
    ts              DateTime64(3, 'UTC'),
    synthetic       UInt8
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY (cluster, kind, namespace, name);

CREATE TABLE IF NOT EXISTS siem.config_risks
(
    risk_id        String,
    ts             DateTime64(3, 'UTC'),
    scope          LowCardinality(String),
    check_id       String,
    title          String,
    severity       LowCardinality(String),
    cluster        String,
    namespace      String,
    resource_kind  String,
    resource_name  String,
    asset_id       String,
    evidence       String,
    remediation    String,
    reference      String,
    synthetic      UInt8
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (scope, risk_id, ts)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

-- AI analysis (assistance only) and feedback.
CREATE TABLE IF NOT EXISTS siem.ai_analyses
(
    analysis_id   String,
    ts            DateTime64(3, 'UTC'),
    kind          LowCardinality(String),
    subject_type  LowCardinality(String),
    subject_id    String,
    requested_by  String,
    status        LowCardinality(String),
    model         String,
    model_digest  String,
    summary       String,
    structured    String,
    confidence    LowCardinality(String),
    uncertainty   String,
    cited_event_ids Array(String),
    redactions    UInt32,
    duration_ms   UInt32,
    prompt_hash   String,
    error         String
)
ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (subject_type, subject_id, ts)
TTL toDateTime(ts) + INTERVAL {{RETENTION_DAYS}} DAY;

CREATE TABLE IF NOT EXISTS siem.ai_feedback
(
    analysis_id String, ts DateTime64(3, 'UTC'), user String, rating Int8, comment String
)
ENGINE = MergeTree ORDER BY (analysis_id, ts);

CREATE TABLE IF NOT EXISTS siem.audit_log
(
    ts DateTime64(3, 'UTC'), request_id String, user String, role LowCardinality(String),
    action LowCardinality(String), resource String, detail String, ip String, outcome LowCardinality(String)
)
ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (ts, user)
TTL toDateTime(ts) + INTERVAL 365 DAY;

CREATE TABLE IF NOT EXISTS siem.saved_filters
(
    filter_id String, owner String, page String, name String, query String, updated_ts DateTime64(3, 'UTC'), removed UInt8
)
ENGINE = ReplacingMergeTree(updated_ts) ORDER BY (owner, filter_id);

-- Rollups for dashboard trends (cheap, long-range).
CREATE TABLE IF NOT EXISTS siem.events_hourly
(
    hour DateTime, family LowCardinality(String), band LowCardinality(String), n UInt64
)
ENGINE = SummingMergeTree ORDER BY (hour, family, band)
TTL hour + INTERVAL {{RETENTION_DAYS}} DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS siem.events_hourly_mv TO siem.events_hourly AS
SELECT toStartOfHour(toDateTime(ts)) AS hour, family,
       multiIf(severity >= 13, 'critical', severity >= 10, 'high', severity >= 7, 'medium', 'low') AS band,
       count() AS n
FROM siem.events GROUP BY hour, family, band;

CREATE TABLE IF NOT EXISTS siem.alerts_hourly
(
    hour DateTime, rule_id String, band LowCardinality(String), n UInt64
)
ENGINE = SummingMergeTree ORDER BY (hour, rule_id, band)
TTL hour + INTERVAL {{RETENTION_DAYS}} DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS siem.alerts_hourly_mv TO siem.alerts_hourly AS
SELECT toStartOfHour(toDateTime(ts)) AS hour, rule_id,
       multiIf(level >= 13, 'critical', level >= 10, 'high', level >= 7, 'medium', 'low') AS band,
       count() AS n
FROM siem.alerts GROUP BY hour, rule_id, band;
