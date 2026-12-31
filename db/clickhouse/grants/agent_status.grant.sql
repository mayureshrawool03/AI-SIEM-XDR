-- Grants for migration 022 on an external ClickHouse. One table per GRANT. Run as an admin user. (docker compose grants these through the migrate service.)
-- siem_api already has SELECT on siem.*; siem_writer needs INSERT on the new table if it was not granted on siem.*.
GRANT INSERT ON siem.agent_status TO siem_writer;
GRANT SELECT ON siem.agent_status TO siem_api;
