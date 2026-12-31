-- Migration 037 on an externally managed ClickHouse. One table per GRANT. Run as an admin user.
-- The writer stores the change timeline; the API already has SELECT on siem.* (siem_api).
GRANT INSERT ON siem.agent_health_events TO siem_writer;
