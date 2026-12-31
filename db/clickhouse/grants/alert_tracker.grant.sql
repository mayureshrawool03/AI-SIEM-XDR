-- Grants for the alert tracker (migration 036). One table per GRANT. Run as an admin user on the ClickHouse server.
-- siem_ai already has SELECT on siem.alerts. It creates tracker records, writes system / Jira events and runs the Jira outbox.
GRANT SELECT, INSERT ON siem.alert_tracker TO siem_ai;
GRANT SELECT, INSERT ON siem.alert_tracker_events TO siem_ai;
GRANT SELECT, INSERT ON siem.alert_jira TO siem_ai;
GRANT SELECT, INSERT ON siem.jira_outbox TO siem_ai;
GRANT SELECT, INSERT ON siem.jira_sync_state TO siem_ai;
-- siem_api already has SELECT on siem.* . It appends analyst actions and queues Jira operations that follow them; it never writes the tracker record, the link or the health row.
GRANT INSERT ON siem.alert_tracker_events TO siem_api;
GRANT INSERT ON siem.jira_outbox TO siem_api;
