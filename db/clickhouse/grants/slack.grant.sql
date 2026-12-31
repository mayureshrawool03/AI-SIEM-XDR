-- Grants for the Slack delivery outbox (migration 018). One table per GRANT. Run as an admin user on the ClickHouse server.
-- siem_ai (the AI service) is the only writer; it already has SELECT on siem.incidents / incident_members / incident_analyses / incident_actions and SELECT, INSERT on siem.job_locks.
GRANT SELECT, INSERT ON siem.slack_outbox TO siem_ai;
-- siem_api already has SELECT on siem.* (the console reads delivery state); it gets no INSERT.
