-- Look-back over recent stored events when NEW threat-intelligence indicators arrive (backend/services/processor/ioc_rescan.py, docs/threat-intel.md).
-- For an EXTERNAL ClickHouse where the `migrate` service does not manage users. Run as an admin user, one statement per line.
-- The processor already reads every event as it arrives; this lets it also READ what is stored for the last TI_RESCAN_HOURS (default 24). READ-ONLY: matches are written
-- through Kafka to the writer, exactly like live matches. Without these grants the look-back says so once in the processor log and switches itself off; live matching is unaffected.
GRANT SELECT ON siem.events TO siem_processor;
GRANT SELECT ON siem.connections TO siem_processor;
GRANT SELECT ON siem.fim_events TO siem_processor;
GRANT SELECT ON siem.processes TO siem_processor;
