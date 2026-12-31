-- Reverses grants/correlation.grant.sql. Drop the user last (revokes first, so a failure never leaves grants behind a missing user).
REVOKE SELECT ON siem.correlation_findings FROM siem_api;
REVOKE SELECT ON siem.correlation_runs FROM siem_api;
REVOKE INSERT ON siem.alerts_hourly FROM siem_correlator;
REVOKE INSERT ON siem.alerts FROM siem_correlator;
REVOKE SELECT, INSERT ON siem.correlation_findings FROM siem_correlator;
REVOKE SELECT, INSERT ON siem.correlation_runs FROM siem_correlator;
REVOKE SELECT, INSERT ON siem.job_locks FROM siem_correlator;
REVOKE SELECT ON siem.rule_suppressions FROM siem_correlator;
REVOKE SELECT ON siem.detection_rules FROM siem_correlator;
REVOKE SELECT ON siem.alerts FROM siem_correlator;
REVOKE SELECT ON siem.events FROM siem_correlator;
DROP USER IF EXISTS siem_correlator;
