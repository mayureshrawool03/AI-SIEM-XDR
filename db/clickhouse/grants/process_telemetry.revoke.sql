-- Reverses grants/process_telemetry.grant.sql.
REVOKE SELECT ON siem.network_events FROM siem_api;
REVOKE SELECT ON siem.process_events FROM siem_api;
REVOKE INSERT ON siem.network_events FROM siem_writer;
REVOKE INSERT ON siem.process_events FROM siem_writer;
