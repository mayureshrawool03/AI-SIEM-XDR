-- 040: two public threat-intelligence feeds that are configured automatically (docs/threat-intel.md). Requires migrations 016 and 039.
--   Feodo-Tracker-recommended-IPs  abuse.ch Feodo Tracker, botnet C2 addresses, published every 5 minutes: refreshed every 5 minutes, confidence 90.
--   ET-compromised-IPs             Proofpoint Emerging Threats list of compromised hosts, a plain IPv4 list: refreshed every 6 hours, confidence 50 (a compromised host is a weaker lead than a C2).
-- Both: plain text, IPv4 only, replace mode (an address the feed drops is withdrawn), no credential, enabled. The addresses were fetched and checked when this migration was written.
-- It runs ONCE (the migration runner records it), and a feed is only added when NO row of that name exists, removed or not. So it never overwrites settings you changed, and a feed you
-- stopped (Stop automatic sync) or removed is never brought back. To get one back, add it again in the console. To have none of them, stop them there: nothing is downloaded from
-- an address you did not approve, and TI_FEEDS_ENABLED=false switches all automatic sync off.
-- Each addition is written to the audit log (user "system", action ioc.source.create).
-- Idempotent. Rollback: db/clickhouse/rollback/040_default_threat_feeds.down.sql (outside migrations/, never applied by the runner).
INSERT INTO siem.audit_log (ts, request_id, user, role, action, resource, detail, ip, outcome)
SELECT now64(3, 'UTC'), 'migration-040-feodo', 'system', 'system', 'ioc.source.create', 'Feodo-Tracker-recommended-IPs', 'default feed added by migration 040: every 5 minutes, text, ip, replace mode', '', 'ok'
WHERE (SELECT count() FROM siem.ioc_feed_sources WHERE feed = 'Feodo-Tracker-recommended-IPs') = 0 AND (SELECT count() FROM siem.audit_log WHERE request_id = 'migration-040-feodo') = 0;

INSERT INTO siem.ioc_feed_sources (feed, url, format, ioc_type, enabled, interval_h, interval_min, replace_mode, default_confidence, expire_days, tags, description, auth_env, auth_header, removed, created_by, created, updated_by, updated)
SELECT 'Feodo-Tracker-recommended-IPs', 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', 'text', 'ip', 1, 1, 5, 1, 90, 0, ['feodo', 'botnet', 'c2', 'abuse.ch'],
       'abuse.ch Feodo Tracker: recommended botnet C2 IP blocklist (published every 5 minutes)', '', '', 0, 'system', now64(3, 'UTC'), 'system', now64(3, 'UTC')
WHERE (SELECT count() FROM siem.ioc_feed_sources WHERE feed = 'Feodo-Tracker-recommended-IPs') = 0;

INSERT INTO siem.audit_log (ts, request_id, user, role, action, resource, detail, ip, outcome)
SELECT now64(3, 'UTC'), 'migration-040-et', 'system', 'system', 'ioc.source.create', 'ET-compromised-IPs', 'default feed added by migration 040: every 6 hours, text, ip, replace mode', '', 'ok'
WHERE (SELECT count() FROM siem.ioc_feed_sources WHERE feed = 'ET-compromised-IPs') = 0 AND (SELECT count() FROM siem.audit_log WHERE request_id = 'migration-040-et') = 0;

INSERT INTO siem.ioc_feed_sources (feed, url, format, ioc_type, enabled, interval_h, interval_min, replace_mode, default_confidence, expire_days, tags, description, auth_env, auth_header, removed, created_by, created, updated_by, updated)
SELECT 'ET-compromised-IPs', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'text', 'ip', 1, 6, 0, 1, 50, 0, ['emerging-threats', 'compromised'],
       'Proofpoint Emerging Threats: IP addresses of compromised hosts', '', '', 0, 'system', now64(3, 'UTC'), 'system', now64(3, 'UTC')
WHERE (SELECT count() FROM siem.ioc_feed_sources WHERE feed = 'ET-compromised-IPs') = 0;
