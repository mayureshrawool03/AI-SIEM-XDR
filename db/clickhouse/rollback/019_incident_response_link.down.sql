-- Reverses migration 019. Stop the API first (it writes incident_id when the column exists). Existing links stored in this column are lost; the alert_id link remains.
ALTER TABLE siem.response_actions DROP COLUMN IF EXISTS incident_id;
