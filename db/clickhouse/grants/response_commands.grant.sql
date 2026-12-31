-- Migration 035 on an externally managed ClickHouse. One table per GRANT. Run as an admin user.
-- The API writes the command record. The signer (optional user) reads the stored approvals and NOTHING else:
--   CREATE USER IF NOT EXISTS siem_signer IDENTIFIED WITH sha256_password BY '<CH_SIGNER_PASSWORD>';
GRANT INSERT ON siem.response_commands TO siem_api;
GRANT SELECT ON siem.response_actions TO siem_signer;
