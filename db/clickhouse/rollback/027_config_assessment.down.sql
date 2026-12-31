-- Reverses migration 027. Deletes server configuration results and retrieved documentation text. Server failures already stored in siem.config_risks stay.
DROP TABLE IF EXISTS siem.host_config_checks;
DROP TABLE IF EXISTS siem.guidance_sources;
