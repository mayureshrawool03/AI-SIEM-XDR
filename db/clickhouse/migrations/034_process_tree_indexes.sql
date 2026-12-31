-- Process tree (docs/process-tree.md): the tree is built from pid, ppid and time (auditd gives no process GUID), so every hop is "the rows of this pid in a time range".
-- ORDER BY starts with asset and time, so without these indexes a pid lookup reads every row of the host in the window. Skip indexes only cover NEW parts; old parts are still correct, just slower.
-- Optional, off the hot path: ALTER TABLE siem.process_events MATERIALIZE INDEX idx_pid; (and idx_ppid, and siem.network_events idx_pid) to index existing data; it rewrites parts, so run it off-hours.
ALTER TABLE siem.process_events ADD INDEX IF NOT EXISTS idx_pid pid TYPE bloom_filter(0.01) GRANULARITY 4;
ALTER TABLE siem.process_events ADD INDEX IF NOT EXISTS idx_ppid ppid TYPE bloom_filter(0.01) GRANULARITY 4;
ALTER TABLE siem.network_events ADD INDEX IF NOT EXISTS idx_pid pid TYPE bloom_filter(0.01) GRANULARITY 4;
