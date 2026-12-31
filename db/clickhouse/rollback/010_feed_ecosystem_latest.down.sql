-- Reverses migration 010. Distro advisories and latest-version data are removed; the demo/upstream feed rows are untouched.
-- Stop the processor's use of distro rows first by deleting them: ALTER TABLE siem.cve_feed DELETE WHERE ecosystem != '';
DROP TABLE IF EXISTS siem.package_latest;
ALTER TABLE siem.cve_feed DROP COLUMN IF EXISTS distro;
ALTER TABLE siem.cve_feed DROP COLUMN IF EXISTS ecosystem;
