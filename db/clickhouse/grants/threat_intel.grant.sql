-- Grants for threat-intelligence feed management (migration 015), for an EXTERNAL ClickHouse where the `migrate` service does not manage users. Run as an admin user.
-- The API (siem_api) records the outcome of each feed import. It already has SELECT on siem.* and INSERT on siem.ioc_feed and siem.ioc_allowlist.
GRANT INSERT ON siem.ioc_feed_status TO siem_api;
GRANT INSERT ON siem.ioc_feed TO siem_api;
GRANT INSERT ON siem.ioc_allowlist TO siem_api;
