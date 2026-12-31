-- Reverses 037. The sensors column held only the latest heartbeat's report (rewritten by the next heartbeat). Dropping agent_health_events DELETES the timeline of changes (restarts, stopped
-- sensors, ...): export it first if you need it. The events rows with family agent.health are not touched.
DROP TABLE IF EXISTS siem.agent_health_events;
ALTER TABLE siem.agent_status DROP COLUMN IF EXISTS sensors;
