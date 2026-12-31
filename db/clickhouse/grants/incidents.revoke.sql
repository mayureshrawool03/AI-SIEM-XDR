REVOKE SELECT, INSERT ON siem.incidents FROM siem_ai;
REVOKE SELECT, INSERT ON siem.incident_members FROM siem_ai;
REVOKE SELECT, INSERT ON siem.incident_analyses FROM siem_ai;
REVOKE SELECT ON siem.incident_actions FROM siem_ai;
REVOKE INSERT ON siem.incident_actions FROM siem_api;
