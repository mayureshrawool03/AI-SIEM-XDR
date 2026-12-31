-- Grants for automatic threat-intelligence feed sync (migration 016), for an EXTERNAL ClickHouse where the `migrate` service does not manage users. Run as an admin user, one statement per line.
-- The API (siem_api): configures sources and queues "sync now" requests. It already has SELECT on siem.*.
GRANT INSERT ON siem.ioc_feed_sources TO siem_api;
GRANT INSERT ON siem.ioc_sync_requests TO siem_api;
-- The feeds worker (siem_feeds): reads its configuration, requests and history; writes indicators, its import history and status; may append to the audit log (INSERT only, no read).
GRANT SELECT ON siem.ioc_feed_sources TO siem_feeds;
GRANT SELECT ON siem.ioc_sync_requests TO siem_feeds;
GRANT SELECT ON siem.ioc_feed_imports TO siem_feeds;
GRANT SELECT ON siem.ioc_feed TO siem_feeds;
GRANT SELECT ON siem.ioc_feed_status TO siem_feeds;
GRANT INSERT ON siem.ioc_feed TO siem_feeds;
GRANT INSERT ON siem.ioc_feed_imports TO siem_feeds;
GRANT INSERT ON siem.ioc_feed_status TO siem_feeds;
GRANT INSERT ON siem.audit_log TO siem_feeds;
