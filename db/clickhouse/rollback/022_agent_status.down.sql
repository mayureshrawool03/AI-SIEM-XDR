-- Reverses migration 022. Only the latest heartbeat details are lost; the next heartbeat would recreate them. Revoke with grants/agent_status.revoke.sql.
DROP TABLE IF EXISTS siem.agent_status;
