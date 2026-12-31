-- Reverses threat_intel_auto.grant.sql (the INSERT grants on siem.ioc_feed / siem.ioc_feed_status of siem_api from threat_intel.grant.sql are kept).
REVOKE INSERT ON siem.ioc_feed_sources FROM siem_api;
REVOKE INSERT ON siem.ioc_sync_requests FROM siem_api;
REVOKE SELECT ON siem.ioc_feed_sources FROM siem_feeds;
REVOKE SELECT ON siem.ioc_sync_requests FROM siem_feeds;
REVOKE SELECT ON siem.ioc_feed_imports FROM siem_feeds;
REVOKE SELECT ON siem.ioc_feed FROM siem_feeds;
REVOKE SELECT ON siem.ioc_feed_status FROM siem_feeds;
REVOKE INSERT ON siem.ioc_feed FROM siem_feeds;
REVOKE INSERT ON siem.ioc_feed_imports FROM siem_feeds;
REVOKE INSERT ON siem.ioc_feed_status FROM siem_feeds;
REVOKE INSERT ON siem.audit_log FROM siem_feeds;
