-- Grants needed by the AI alert path. ClickHouse allows ONE table per GRANT statement. Run as an admin user on the ClickHouse server.
-- (siem_ai already has SELECT on siem.alerts, which the duplicate / rate checks use.)

-- A. Always needed once migration 007 is applied (shadow AND alerts mode): the decision log.
GRANT SELECT, INSERT ON siem.ai_alert_log TO siem_ai;

-- B. Only for AI_DETECT_MODE=alerts: writing alerts. siem.alerts has a materialised view (alerts_hourly_mv -> alerts_hourly); ClickHouse evaluates it with
--    the inserting user's privileges, so the target table needs INSERT too. (Expected from how the writer user is set up; verify on first use.)
GRANT INSERT ON siem.alerts TO siem_ai;
GRANT INSERT ON siem.alerts_hourly TO siem_ai;
