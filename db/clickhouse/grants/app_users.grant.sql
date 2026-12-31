-- Grant needed by Administration > Users (migration 008). siem_api already has SELECT on siem.*; it needs INSERT on the new table.
-- Run as an admin user on the ClickHouse server.
GRANT INSERT ON siem.app_users TO siem_api;
