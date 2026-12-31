-- Removes the managed-rule tables of migration 026. THIS DELETES every imported and custom rule and their change history: export the rules first (Rules page > Export).
-- Built-in detection is unaffected. A built-in rule that had been switched off runs again.
DROP TABLE IF EXISTS siem.rule_engine_status;
DROP TABLE IF EXISTS siem.detection_rules;
