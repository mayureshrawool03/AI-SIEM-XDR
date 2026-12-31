-- 017: forced password change at first sign-in (docs/security.md, "First sign-in").
--   app_users.must_change   1 = the account's password was set by an administrator (a new account, or a reset) and the person must choose their own before the console lets them do anything else.
--                           Written ONLY by the API (siem_api, which already has INSERT on app_users). Cleared only when the person has successfully changed the password. Existing accounts default to 0.
-- Idempotent. Rollback: db/clickhouse/rollback/017_must_change_password.down.sql (outside migrations/, never applied by the runner).
ALTER TABLE siem.app_users ADD COLUMN IF NOT EXISTS must_change UInt8 DEFAULT 0;
