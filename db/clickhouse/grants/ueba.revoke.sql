-- Removes the UEBA grants (stop UEBA first: UEBA_MODE=off). Data stays.
REVOKE SELECT, INSERT ON siem.ueba_baselines FROM siem_ai;
REVOKE SELECT, INSERT ON siem.ueba_findings FROM siem_ai;
REVOKE SELECT, INSERT ON siem.ueba_runs FROM siem_ai;
REVOKE SELECT ON siem.ueba_finding_status FROM siem_ai;
REVOKE SELECT ON siem.ueba_feedback FROM siem_ai;
REVOKE SELECT ON siem.ueba_suppressions FROM siem_ai;
REVOKE INSERT ON siem.ueba_finding_status FROM siem_api;
REVOKE INSERT ON siem.ueba_feedback FROM siem_api;
REVOKE INSERT ON siem.ueba_suppressions FROM siem_api;
