#!/usr/bin/env bash
# Backup of the console's state (docs/backup.md). Credentials come from the environment (CLICKHOUSE_URL, CH_BACKUP_USER, CH_BACKUP_PASSWORD or CH_BACKUP_PASSWORD_FILE), never from arguments.
#   ./scripts/backup.sh [--tier derived] [--ingest-db PATH] [--gpg-recipient KEY] ...      see: python3 scripts/backup.py backup --help
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 scripts/backup.py backup "$@"
