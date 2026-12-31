-- 039: sub-hour refresh interval for automatic threat-intelligence feeds (docs/threat-intel.md). Requires migration 016.
--   interval_min  minutes between refreshes, 5-59, for a feed that must be refreshed more often than hourly (for example abuse.ch Feodo Tracker, which publishes every 5 minutes).
--                 0 (the default, and every existing row) = the interval is interval_h hours, exactly as before: no existing feed's schedule changes.
--                 When interval_min > 0 the API stores interval_h = 1 beside it (what a worker from before this migration reads: hourly, never faster).
-- Idempotent. Rollback: db/clickhouse/rollback/039_ioc_feed_interval_minutes.down.sql (outside migrations/, never applied by the runner).
ALTER TABLE siem.ioc_feed_sources ADD COLUMN IF NOT EXISTS interval_min UInt32 DEFAULT 0 AFTER interval_h;
