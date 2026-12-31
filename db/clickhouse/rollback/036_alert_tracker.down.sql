-- Reverses migration 036. Stop the tracker first (TRACKER_ENABLED=false and JIRA_ENABLED=false on the ai service) and revoke with grants/alert_tracker.revoke.sql.
-- THIS DELETES the tracker records, their hash-chained history and the Jira link / outbox. That is the evidence of how alerts were handled: take a backup first
-- (scripts/backup.py includes these tables). siem.alerts, siem.alert_status and every Jira issue are NOT touched (issues stay in Jira, labelled siem-alert).
DROP TABLE IF EXISTS siem.jira_sync_state;
DROP TABLE IF EXISTS siem.jira_outbox;
DROP TABLE IF EXISTS siem.alert_jira;
DROP TABLE IF EXISTS siem.alert_tracker_events;
DROP TABLE IF EXISTS siem.alert_tracker;
