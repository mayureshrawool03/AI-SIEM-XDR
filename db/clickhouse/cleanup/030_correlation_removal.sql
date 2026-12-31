-- MANUAL, OPERATOR-ONLY cleanup after the Correlation feature was removed from the code (docs/correlation-removal.md).
-- It is NOT in migrations/, so the migrate service never runs it. Nothing in the application needs it: the code simply no longer reads or writes these objects.
-- Run only after the new api/ui/ai/processor images are live, the `correlator` deployment/container is gone, and you decided you do not need the stored findings.
--
-- 0. BACK UP FIRST if you may want the findings later (run from a shell, not in this file):
--      clickhouse-client --query "SELECT * FROM siem.correlation_findings FORMAT Native" > correlation_findings.native
--      clickhouse-client --query "SELECT * FROM siem.correlation_runs     FORMAT Native" > correlation_runs.native
-- 1. Grants and the database user (the same statements as grants/correlation.revoke.sql):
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
-- 2. The two tables migration 030 created. DESTRUCTIVE: the findings and run history are gone afterwards.
--    Reverse: re-apply db/clickhouse/migrations/030_correlation.sql (empty tables) and load the backup from step 0.
DROP TABLE IF EXISTS siem.correlation_findings;
DROP TABLE IF EXISTS siem.correlation_runs;
-- 3. NOT removed on purpose:
--    * siem.alerts rows with source = 'correlation' / rule_id 'sx-cor-*' (alert history, still shown on the alerts pages).
--    * siem.detection_rules rows with kind = 'correlation' (append-only rule history; the code now hides and ignores them).
--    * siem.recommendation_actions rows for correlation findings (shared table; the subject ids no longer match anything).
--    * siem.job_locks (shared by other workers).
