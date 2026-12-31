-- Reverses migration 039. Feeds saved with a sub-hour interval fall back to the hourly interval_h stored beside them (1 h). Run on the ClickHouse server as an admin user.
ALTER TABLE siem.ioc_feed_sources DROP COLUMN IF EXISTS interval_min;
-- Only if the migration runner should re-apply it on its next run, also forget that 039 was applied:
-- ALTER TABLE siem.schema_migrations DELETE WHERE version = 39 SETTINGS mutations_sync = 1;
