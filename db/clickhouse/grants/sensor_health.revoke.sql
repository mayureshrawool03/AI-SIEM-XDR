-- Reverses grants/sensor_health.grant.sql.
REVOKE INSERT ON siem.agent_health_events FROM siem_writer;
