-- 010: distro-aware CVE advisories and a store for "latest available version" data.
-- Apply by hand on an external ClickHouse (see db/README.md). Everything is additive and optional: without it the stack keeps matching upstream ranges and the
-- console reports the latest version as unavailable.

-- Distro advisories (e.g. OSV Debian / Ubuntu / AlmaLinux data) carry the distro's fixed version INCLUDING its revision, which makes backports visible.
--   ecosystem: '' = upstream range (default, as before) | dpkg | rpm | apk      distro: '' | debian:12 | ubuntu:22.04 | almalinux:9 ...
-- Use a distinct `source` per distro (e.g. 'osv:Debian:12'): the table's sorting key is (package, cve_id, source).
ALTER TABLE siem.cve_feed ADD COLUMN IF NOT EXISTS ecosystem LowCardinality(String) DEFAULT '';
ALTER TABLE siem.cve_feed ADD COLUMN IF NOT EXISTS distro LowCardinality(String) DEFAULT '';

-- Latest version available from a trusted package index, with where it came from and when it was fetched. Filled by
-- backend/services/feeds/debian_index.py (Debian/Ubuntu `Packages` indexes); never guessed.
CREATE TABLE IF NOT EXISTS siem.package_latest
(
    ecosystem      LowCardinality(String),
    distro         String,
    package        String,
    latest_version String,
    source         String,
    source_ref     String,
    fetched        DateTime,
    updated        DateTime DEFAULT now()
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY (ecosystem, distro, package, source);
