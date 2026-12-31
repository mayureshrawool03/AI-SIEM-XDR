-- Rollback of 028: drops the AI Analysis history (requested/generated analyses, reviews, feedback). The audit log keeps its own entries.
DROP TABLE IF EXISTS siem.analysis_history;
