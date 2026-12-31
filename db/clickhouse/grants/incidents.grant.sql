-- Grants for the incident engine (migration 009). ClickHouse allows ONE table per GRANT. Run as an admin user on the ClickHouse server.
-- siem_ai already has SELECT on siem.alerts (it reads the alerts it correlates); siem_api already has SELECT on siem.* .
GRANT SELECT, INSERT ON siem.incidents TO siem_ai;
GRANT SELECT, INSERT ON siem.incident_members TO siem_ai;
GRANT SELECT, INSERT ON siem.incident_analyses TO siem_ai;
GRANT SELECT ON siem.incident_actions TO siem_ai;        -- read-only: the analyst feedback that adjusts prioritisation
GRANT INSERT ON siem.incident_actions TO siem_api;       -- the only writer of analyst actions
