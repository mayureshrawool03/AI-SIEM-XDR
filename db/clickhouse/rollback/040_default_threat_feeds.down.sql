-- Reverses migration 040: removes the two default feeds' settings, but only the rows the migration wrote (created_by = 'system'); a feed of the same name you configured yourself is untouched.
-- The indicators they loaded (siem.ioc_feed) stay until you remove them in the console. Run on the ClickHouse server as an admin user.
ALTER TABLE siem.ioc_feed_sources DELETE WHERE created_by = 'system' AND feed IN ('Feodo-Tracker-recommended-IPs', 'ET-compromised-IPs') SETTINGS mutations_sync = 1;
-- Only if the migration runner should re-apply it on its next run, also forget that 040 was applied:
-- ALTER TABLE siem.schema_migrations DELETE WHERE version = 40 SETTINGS mutations_sync = 1;
