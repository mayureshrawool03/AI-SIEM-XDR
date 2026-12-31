-- Rollback for 014_system_logs.sql. Destroys the stored system-log copy and the source health table (siem.events keeps every record).
DROP TABLE IF EXISTS siem.log_source_health;
DROP TABLE IF EXISTS siem.system_logs;
