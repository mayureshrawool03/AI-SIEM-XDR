-- Reverses migration 021. Suppressed rules start raising alerts again at the processor's next feed refresh (about a minute). THIS DELETES the suppression history; export first (scripts/backup.sh).
DROP TABLE IF EXISTS siem.rule_suppressions;
