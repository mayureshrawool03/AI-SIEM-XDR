-- Reverses grants/response_commands.grant.sql. Drop the user last.
REVOKE SELECT ON siem.response_actions FROM siem_signer;
REVOKE INSERT ON siem.response_commands FROM siem_api;
DROP USER IF EXISTS siem_signer;
