-- Undo detection_rules.grant.sql
REVOKE SELECT ON siem.detection_rules FROM siem_processor;
REVOKE SELECT ON siem.detection_rules FROM siem_api;
REVOKE INSERT ON siem.detection_rules FROM siem_api;
REVOKE SELECT ON siem.rule_engine_status FROM siem_api;
REVOKE INSERT ON siem.rule_engine_status FROM siem_writer;
