-- Reverses migration 020. THIS DELETES every asset criticality / owner / tag. Export first (scripts/backup.sh includes siem.asset_attributes). Revoke with grants/ops_priority.revoke.sql.
DROP TABLE IF EXISTS siem.asset_attributes;
