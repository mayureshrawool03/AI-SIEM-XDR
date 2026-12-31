-- Reverses migration 017. Run on the ClickHouse server as an admin user. Accounts whose first-sign-in change is still pending stop being forced to change their password (the temporary password
-- an administrator gave them keeps working): complete or reset those accounts first if that matters.
ALTER TABLE siem.app_users DROP COLUMN IF EXISTS must_change;
-- Only if the migration runner (docker-compose) should re-create it on its next run, also forget that 017 was applied:
-- ALTER TABLE siem.schema_migrations DELETE WHERE version = 17 SETTINGS mutations_sync = 1;
