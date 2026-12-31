-- Reverses migration 023. Only the latest resource readings are lost.
ALTER TABLE siem.agent_status DROP COLUMN IF EXISTS metrics;
