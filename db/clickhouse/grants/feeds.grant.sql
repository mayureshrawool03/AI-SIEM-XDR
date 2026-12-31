-- The least-privilege database user of the automatic vulnerability-data importer (feeds-worker), for an EXTERNAL ClickHouse where the `migrate` service does not
-- manage users. Run as an admin user on the ClickHouse server; one table per GRANT statement. Replace the password with the value of CH_FEEDS_PASSWORD
-- (8-128 characters of [A-Za-z0-9_-+=.@#%^*]); do not paste it into a shared terminal history.
CREATE USER IF NOT EXISTS siem_feeds IDENTIFIED WITH sha256_password BY '<CH_FEEDS_PASSWORD>';

-- What it must read: the hosts it covers and its own state.
GRANT SELECT ON siem.assets TO siem_feeds;
GRANT SELECT ON siem.software_inventory TO siem_feeds;
GRANT SELECT ON siem.cve_feed TO siem_feeds;
GRANT SELECT ON siem.package_latest TO siem_feeds;
GRANT SELECT ON siem.feed_imports TO siem_feeds;
GRANT SELECT ON siem.feed_scheduler TO siem_feeds;
GRANT SELECT ON siem.job_locks TO siem_feeds;

-- What it writes: only the feed tables, its heartbeat and its lock ledger.
GRANT INSERT ON siem.cve_feed TO siem_feeds;
GRANT INSERT ON siem.package_latest TO siem_feeds;
GRANT INSERT ON siem.feed_imports TO siem_feeds;
GRANT INSERT ON siem.feed_scheduler TO siem_feeds;
GRANT INSERT ON siem.job_locks TO siem_feeds;

-- Removing advisories / package versions the upstream no longer publishes (only after a COMPLETE import).
GRANT ALTER DELETE ON siem.cve_feed TO siem_feeds;
GRANT ALTER DELETE ON siem.package_latest TO siem_feeds;
