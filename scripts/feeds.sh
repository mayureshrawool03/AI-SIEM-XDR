#!/usr/bin/env bash
# Vulnerability data (CVE advisories + package indexes): import, refresh and inspect.   ./scripts/feeds.sh status | check-schema | refresh | import-cve ... | import-index ...
# Schedule `refresh` once a day, e.g. cron:   17 3 * * *  cd /path/to/repo && ./scripts/feeds.sh refresh >> /var/log/siem-feeds.log 2>&1
# Needs .env (CH_ADMIN_PASSWORD) and, for an external ClickHouse, CLICKHOUSE_URL / CH_ADMIN_USER in .env. Exit status is non-zero when something failed or needs attention.
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || set -- status
exec docker compose --profile feeds run --rm feeds "$@"
