-- Removes the response-command audit table of migration 035. THIS DELETES THE RECORD of which commands were signed: export it first if your compliance period requires it.
DROP TABLE IF EXISTS siem.response_commands;
