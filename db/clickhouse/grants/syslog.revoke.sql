REVOKE INSERT ON siem.system_logs FROM siem_writer;
REVOKE INSERT ON siem.log_source_health FROM siem_writer;
REVOKE SELECT ON siem.system_logs FROM siem_api;
REVOKE SELECT ON siem.log_source_health FROM siem_api;
