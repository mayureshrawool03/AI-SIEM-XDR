-- Migration 032 on an externally managed ClickHouse. One table per GRANT. Run as an admin user, after the migration.
-- The writer stores the rows. siem_api (reads siem.*) and siem_correlator / siem_ai get no extra grant: nothing outside the console API reads these tables yet.
GRANT INSERT ON siem.process_events TO siem_writer;
GRANT INSERT ON siem.network_events TO siem_writer;
GRANT SELECT ON siem.process_events TO siem_api;
GRANT SELECT ON siem.network_events TO siem_api;
