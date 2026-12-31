-- Reverses migration 016 (automatic threat-intelligence feed sync). Run on the ClickHouse server as an admin user.
-- 1. Revoke the grants first: db/clickhouse/grants/threat_intel_auto.revoke.sql
-- 2. Drops the feed source settings, sync requests and automatic import history. The indicators themselves (siem.ioc_feed) and the matches are kept; manual uploads keep working.
DROP TABLE IF EXISTS siem.ioc_feed_sources;
DROP TABLE IF EXISTS siem.ioc_sync_requests;
DROP TABLE IF EXISTS siem.ioc_feed_imports;
ALTER TABLE siem.ioc_feed_status DROP COLUMN IF EXISTS next_run;
ALTER TABLE siem.ioc_feed_status DROP COLUMN IF EXISTS mode;
ALTER TABLE siem.ioc_feed_status DROP COLUMN IF EXISTS version;
ALTER TABLE siem.ioc_feed_status DROP COLUMN IF EXISTS consecutive_failures;
ALTER TABLE siem.ioc_feed_status DROP COLUMN IF EXISTS content_sha;
-- Only if the migration runner (docker-compose) should re-create them on its next run, also forget that 016 was applied:
-- ALTER TABLE siem.schema_migrations DELETE WHERE version = 16 SETTINGS mutations_sync = 1;
