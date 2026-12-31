-- Removes the automatic importer's database user (stop the feeds-worker first). Imported data stays.
DROP USER IF EXISTS siem_feeds;
