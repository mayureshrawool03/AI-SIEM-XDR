-- 023: resource usage the agent reports in its heartbeat (agent 1.3.0+): JSON with cpu / memory / disk / network readings. Latest value only, no history.
--   "" = the heartbeat carried none. Written by the writer, read by the API; the grants of migration 022 cover it.
--   Safe in any order: until this column exists ClickHouse ignores the extra field on insert and the console says the platform is not updated.
ALTER TABLE siem.agent_status ADD COLUMN IF NOT EXISTS metrics String AFTER stats;
