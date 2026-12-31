-- Reverses migration 013 (stop the ai service's UEBA loop first: UEBA_MODE=off). Alerts that UEBA already raised stay in siem.alerts.
DROP TABLE IF EXISTS siem.ueba_suppressions;
DROP TABLE IF EXISTS siem.ueba_feedback;
DROP TABLE IF EXISTS siem.ueba_finding_status;
DROP TABLE IF EXISTS siem.ueba_runs;
DROP TABLE IF EXISTS siem.ueba_findings;
DROP TABLE IF EXISTS siem.ueba_baselines;
