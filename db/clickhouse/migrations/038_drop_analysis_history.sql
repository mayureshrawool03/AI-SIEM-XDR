-- 038: the AI Analysis workspace (Server Posture, Attack Paths and the analysis tab) was removed from KAVACH, so nothing reads or writes siem.analysis_history any more.
--   It held only what people and the model did in that workspace (requested/generated analyses, reviews, feedback, exports). It is not shared: alerts, incidents, hosts, vulnerabilities,
--   network data and the audit log (siem.audit_log, which kept its own entries of those actions) are NOT touched.
--   THIS DELETES THE TABLE AND ITS ROWS. Export it first if you need the history (see rollback/038_drop_analysis_history.down.sql, which recreates it EMPTY).
--   Idempotent. Migration 028 stays as it was (history and checksum); on a fresh install 028 creates the table and this file drops it again.
DROP TABLE IF EXISTS siem.analysis_history;
