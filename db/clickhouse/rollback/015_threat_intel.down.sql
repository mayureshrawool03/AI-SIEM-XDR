-- Reverses migration 015 (threat intelligence feed management). Run on the ClickHouse server as an admin user.
-- 1. Revoke the grant first: db/clickhouse/grants/threat_intel.revoke.sql
-- 2. Drops the import history only. The indicators themselves (siem.ioc_feed) and the matches are kept.
DROP TABLE IF EXISTS siem.ioc_feed_status;
ALTER TABLE siem.ioc_feed DROP COLUMN IF EXISTS expires_ts;
ALTER TABLE siem.ioc_feed DROP COLUMN IF EXISTS reference;
-- Only if the migration runner (docker-compose) should re-create them on its next run, also forget that 015 was applied:
-- ALTER TABLE siem.schema_migrations DELETE WHERE version = 15 SETTINGS mutations_sync = 1;
