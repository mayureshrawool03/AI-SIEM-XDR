-- Rollback of 029: drops the detector's run history. Findings, scans and reviews are untouched.
DROP TABLE IF EXISTS siem.ai_detect_runs;
