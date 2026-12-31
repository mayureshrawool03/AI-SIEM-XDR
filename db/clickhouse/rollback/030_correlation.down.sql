-- Rolls back migration 030. Findings and run history are derived data: the alerts a correlation rule raised stay in siem.alerts.
DROP TABLE IF EXISTS siem.correlation_findings;
DROP TABLE IF EXISTS siem.correlation_runs;
