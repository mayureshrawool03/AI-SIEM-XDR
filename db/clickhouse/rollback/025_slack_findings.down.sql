-- Rollback of 025. Dropping slack_finding_state forgets which findings were already posted: switching notifications on again records the existing ones first, without posting them.
DROP TABLE IF EXISTS siem.slack_settings;
DROP TABLE IF EXISTS siem.slack_finding_state;
