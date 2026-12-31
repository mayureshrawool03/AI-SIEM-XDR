REVOKE INSERT ON siem.asset_attributes FROM siem_api;
REVOKE INSERT ON siem.rule_suppressions FROM siem_api;
REVOKE SELECT ON siem.asset_attributes FROM siem_ai;
REVOKE SELECT ON siem.rule_suppressions FROM siem_processor;
