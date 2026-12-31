-- Rolls back migration 032: the typed process / connection tables. The same records also exist as rows in siem.events (family process / network.connection) and are NOT removed here.
DROP TABLE IF EXISTS siem.network_events;
DROP TABLE IF EXISTS siem.process_events;
