-- Reverses migration 011 (deletes the import history only; imported advisories and package versions stay).
DROP TABLE IF EXISTS siem.feed_imports;
