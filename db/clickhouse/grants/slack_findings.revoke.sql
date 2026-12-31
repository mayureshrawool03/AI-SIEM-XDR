REVOKE INSERT ON siem.slack_settings FROM siem_api;
REVOKE SELECT ON siem.slack_settings FROM siem_ai;
REVOKE SELECT, INSERT ON siem.slack_finding_state FROM siem_ai;
REVOKE SELECT ON siem.recommendation_actions FROM siem_ai;
