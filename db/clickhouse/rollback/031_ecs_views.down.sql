-- Rolls back migration 031: the ECS views only. Stored events and alerts are untouched.
DROP VIEW IF EXISTS siem.alerts_ecs;
DROP VIEW IF EXISTS siem.events_ecs;
