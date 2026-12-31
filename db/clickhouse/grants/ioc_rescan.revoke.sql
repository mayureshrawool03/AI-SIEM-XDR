-- Reverses grants/ioc_rescan.grant.sql: the processor can no longer read stored events (the look-back for new indicators switches itself off; live matching is unaffected).
REVOKE SELECT ON siem.events FROM siem_processor;
REVOKE SELECT ON siem.connections FROM siem_processor;
REVOKE SELECT ON siem.fim_events FROM siem_processor;
REVOKE SELECT ON siem.processes FROM siem_processor;
