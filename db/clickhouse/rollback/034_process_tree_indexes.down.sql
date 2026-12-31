-- Removes the pid indexes added by 034. No data is touched.
ALTER TABLE siem.process_events DROP INDEX IF EXISTS idx_pid;
ALTER TABLE siem.process_events DROP INDEX IF EXISTS idx_ppid;
ALTER TABLE siem.network_events DROP INDEX IF EXISTS idx_pid;
