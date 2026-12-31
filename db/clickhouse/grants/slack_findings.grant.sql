-- Grants for migration 025. Run as an admin user on the ClickHouse server, AFTER migrations 018 + grants/slack.grant.sql and (for decisions on recommendations) 024.
-- siem_api already has SELECT on siem.*.
GRANT INSERT ON siem.slack_settings TO siem_api;                       -- the only writer of the notification settings (an administrator, through the console)
GRANT SELECT ON siem.slack_settings TO siem_ai;
GRANT SELECT, INSERT ON siem.slack_finding_state TO siem_ai;           -- the only writer of what has been notified
GRANT SELECT ON siem.recommendation_actions TO siem_ai;                -- so a finding resolved or dismissed before sending is not posted (needs migration 024)
