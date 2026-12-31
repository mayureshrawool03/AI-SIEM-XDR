-- Grants for system logs (migration 014), for an EXTERNAL ClickHouse where the `migrate` service does not manage users. Run as an admin user.
-- The writer already has INSERT on siem.* and the API SELECT on siem.*, so on a deployment that used the standard grants nothing more is needed.
-- If you grant per table instead, these are the only two new tables:
GRANT INSERT ON siem.system_logs TO siem_writer;
GRANT INSERT ON siem.log_source_health TO siem_writer;
GRANT SELECT ON siem.system_logs TO siem_api;
GRANT SELECT ON siem.log_source_health TO siem_api;
-- siem.dead_letters is read by the API to show ingestion errors per host (it already has SELECT on siem.*).
