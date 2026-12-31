-- Migration 026 on an externally managed ClickHouse: run after db/clickhouse/migrations/026_detection_rules.sql (one table per GRANT statement).
GRANT SELECT ON siem.detection_rules TO siem_processor;
GRANT SELECT ON siem.detection_rules TO siem_api;
GRANT INSERT ON siem.detection_rules TO siem_api;
GRANT SELECT ON siem.rule_engine_status TO siem_api;
GRANT INSERT ON siem.rule_engine_status TO siem_writer;
