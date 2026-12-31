-- Grants for UEBA (migration 013), for an EXTERNAL ClickHouse where the `migrate` service does not manage users. One table per GRANT. Run as an admin user.
-- The ai service (siem_ai): reads telemetry (events, processes, assets already granted), writes only its own UEBA tables, reads the analyst-owned ones.
GRANT SELECT, INSERT ON siem.ueba_baselines TO siem_ai;
GRANT SELECT, INSERT ON siem.ueba_findings TO siem_ai;
GRANT SELECT, INSERT ON siem.ueba_runs TO siem_ai;
GRANT SELECT ON siem.ueba_finding_status TO siem_ai;
GRANT SELECT ON siem.ueba_feedback TO siem_ai;
GRANT SELECT ON siem.ueba_suppressions TO siem_ai;
GRANT SELECT ON siem.processes TO siem_ai;
GRANT SELECT, INSERT ON siem.job_locks TO siem_ai;           -- lets several ai replicas share one UEBA schedule (migration 012)
-- The API (siem_api): the analysts' lifecycle, verdicts and suppressions. It already has SELECT on siem.*.
GRANT INSERT ON siem.ueba_finding_status TO siem_api;
GRANT INSERT ON siem.ueba_feedback TO siem_api;
GRANT INSERT ON siem.ueba_suppressions TO siem_api;
-- OPTIONAL, only for UEBA_MODE=alerts (UEBA findings that pass the policy gates become alerts). siem.alerts feeds a materialised view whose target needs INSERT too.
-- If siem_ai already has these because of AI_DETECT_MODE=alerts, nothing more is needed. Revoke with ueba.revoke.sql when you go back to shadow mode.
-- GRANT INSERT ON siem.alerts TO siem_ai;
-- GRANT INSERT ON siem.alerts_hourly TO siem_ai;
