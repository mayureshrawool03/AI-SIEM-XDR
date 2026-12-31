-- Grant for migration 024. Run as an admin user on the ClickHouse server. siem_api already has SELECT on siem.*.
GRANT INSERT ON siem.recommendation_actions TO siem_api;      -- the only writer of recommendation status and history
