-- A read-only user for scripts/backup.py (docs/backup.md). Create the user yourself with a password of your own (do not put a password in a file in this repository), for example:
--   CREATE USER IF NOT EXISTS siem_backup IDENTIFIED WITH sha256_password BY '<a long random password>';
-- then run this as an administrator. The backup only reads. A RESTORE needs INSERT: use an administrator account for that, for as long as the restore takes.
GRANT SELECT ON siem.* TO siem_backup;
GRANT SELECT ON system.tables TO siem_backup;
GRANT SELECT ON system.columns TO siem_backup;
