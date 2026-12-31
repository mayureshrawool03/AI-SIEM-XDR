-- Reverses migration 018. Stop sending first (unset NOTIFY_SLACK_WEBHOOK_URL on the ai service, or NOTIFY_SLACK_ENABLED=false), revoke with grants/slack.revoke.sql.
-- THIS DELETES the delivery record (which incidents were posted to Slack, failures and retries). Nothing in Slack is removed.
DROP TABLE IF EXISTS siem.slack_outbox;
