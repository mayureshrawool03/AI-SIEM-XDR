-- Kept after migration 038 dropped siem.analysis_history: removes the old INSERT grant of siem_api (harmless if it is already gone). Run as an admin user.
REVOKE INSERT ON siem.analysis_history FROM siem_api;
