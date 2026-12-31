-- Reverses the alert-writing grants. Run on the ClickHouse server as an admin user, after setting AI_DETECT_MODE=shadow (or off).
REVOKE INSERT ON siem.alerts FROM siem_ai;
REVOKE INSERT ON siem.alerts_hourly FROM siem_ai;
-- Only if you are also rolling back migration 007 (db/clickhouse/rollback/007_ai_alerts.down.sql):
REVOKE SELECT, INSERT ON siem.ai_alert_log FROM siem_ai;
