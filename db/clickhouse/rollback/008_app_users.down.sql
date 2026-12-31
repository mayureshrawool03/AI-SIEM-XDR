-- Reverses migration 008 (console user accounts). Run on the ClickHouse server as an admin user.
-- 1. Revoke the grant first: db/clickhouse/grants/app_users.revoke.sql
-- 2. Drops EVERY account created in Administration > Users. The built-in admin / analyst / viewer logins (from the deployment secrets) are unaffected.
DROP TABLE IF EXISTS siem.app_users;
-- Only if the migration runner (docker-compose) should re-create the table on its next run, also forget that 008 was applied:
-- ALTER TABLE siem.schema_migrations DELETE WHERE version = 8 SETTINGS mutations_sync = 1;
