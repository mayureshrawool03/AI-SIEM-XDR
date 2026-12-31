-- Reverses threat_intel.grant.sql. Only the new table's grant is revoked: siem_api keeps the INSERT on ioc_feed / ioc_allowlist it had before migration 015.
REVOKE INSERT ON siem.ioc_feed_status FROM siem_api;
