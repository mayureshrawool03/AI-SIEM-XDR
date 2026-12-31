-- Grant for migration 029. Run as an admin user on the ClickHouse server. The ai service writes its own run history; siem_api already has SELECT on siem.*.
GRANT SELECT, INSERT ON siem.ai_detect_runs TO siem_ai;
