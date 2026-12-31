REVOKE SELECT, INSERT ON siem.alert_tracker FROM siem_ai;
REVOKE SELECT, INSERT ON siem.alert_tracker_events FROM siem_ai;
REVOKE SELECT, INSERT ON siem.alert_jira FROM siem_ai;
REVOKE SELECT, INSERT ON siem.jira_outbox FROM siem_ai;
REVOKE SELECT, INSERT ON siem.jira_sync_state FROM siem_ai;
REVOKE INSERT ON siem.alert_tracker_events FROM siem_api;
REVOKE INSERT ON siem.jira_outbox FROM siem_api;
