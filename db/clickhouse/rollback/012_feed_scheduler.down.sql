-- Reverses migration 012 (stop the feeds-worker first). Imported advisories, package versions and the import history stay.
DROP TABLE IF EXISTS siem.feed_scheduler;
DROP TABLE IF EXISTS siem.job_locks;
