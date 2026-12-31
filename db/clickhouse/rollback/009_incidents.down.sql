-- Reverses migration 009. Run on the ClickHouse server as an admin user. THIS DELETES every incident, its analyses and the analyst action / feedback history.
-- 1. Stop the correlation engine first (INCIDENTS_ENABLED=false on the ai service) and revoke: db/clickhouse/grants/incidents.revoke.sql
-- 2. If you need the audit trail, export siem.incident_actions before dropping it.
DROP TABLE IF EXISTS siem.incident_actions;
DROP TABLE IF EXISTS siem.incident_analyses;
DROP TABLE IF EXISTS siem.incident_members;
DROP TABLE IF EXISTS siem.incidents;
