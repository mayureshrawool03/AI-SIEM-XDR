-- Migration 027 on an externally managed ClickHouse: run after db/clickhouse/migrations/027_config_assessment.sql (one table per GRANT statement).
GRANT INSERT ON siem.host_config_checks TO siem_writer;
GRANT SELECT ON siem.host_config_checks TO siem_api;
GRANT SELECT ON siem.guidance_sources TO siem_api;
GRANT INSERT ON siem.guidance_sources TO siem_api;
