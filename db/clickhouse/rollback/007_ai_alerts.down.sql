-- Reverses migration 007 (AI alert decision log). Run on the ClickHouse server as an admin user. Safe to run when no AI alerts exist.
-- 1. Switch the detector off or back to shadow first: set AI_DETECT_MODE=shadow (or off) and restart the ai service.
-- 2. Revoke the grants: db/clickhouse/grants/ai_alerts.revoke.sql
DROP TABLE IF EXISTS siem.ai_alert_log;
-- Optional, only if you also want to REMOVE the AI alerts that were already written to siem.alerts (a ClickHouse mutation; it rewrites parts and can be slow).
-- Analysts' triage records in siem.alert_status for those alerts are not touched. Uncomment to use:
-- ALTER TABLE siem.alerts DELETE WHERE source = 'ai-detector';
