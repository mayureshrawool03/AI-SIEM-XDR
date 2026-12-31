-- Rollback of 024: drops the recommendation history (status decisions, saved AI analyses, links to response requests). The audit log keeps its own entries.
DROP TABLE IF EXISTS siem.recommendation_actions;
