-- 019: link response actions to incidents (docs/incidents.md, "Owner, due date and response actions").
--   response_actions already carries alert_id and investigation_id; incident_id is the third link, set when an analyst requests an action FROM an incident.
--   An action is also shown on an incident when its alert_id is one of the incident's member alerts, so older actions need no backfill.
--   Written ONLY by the API (siem_api, which already has INSERT on response_actions). Existing rows get ''.
-- Idempotent. Rollback: db/clickhouse/rollback/019_incident_response_link.down.sql (outside migrations/, never applied by the runner).
ALTER TABLE siem.response_actions ADD COLUMN IF NOT EXISTS incident_id String DEFAULT '';
