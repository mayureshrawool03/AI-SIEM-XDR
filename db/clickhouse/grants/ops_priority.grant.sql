-- Grants for migrations 019-021 (response link, asset attributes, rule suppressions). One table per GRANT. Run as an admin user on the ClickHouse server.
-- siem_api already has SELECT on siem.* and INSERT on siem.response_actions.
GRANT INSERT ON siem.asset_attributes TO siem_api;       -- the only writer of asset criticality / ownership
GRANT INSERT ON siem.rule_suppressions TO siem_api;      -- the only writer of suppressions (create and remove)
GRANT SELECT ON siem.asset_attributes TO siem_ai;        -- the incident engine reads criticality for priority; it cannot change it
GRANT SELECT ON siem.rule_suppressions TO siem_processor; -- the processor reads active suppressions; it cannot change them
