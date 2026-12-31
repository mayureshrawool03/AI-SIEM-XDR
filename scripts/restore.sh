#!/usr/bin/env bash
# Verify, then restore a backup (docs/backup.md). Restoring needs a ClickHouse user that can INSERT: use an administrator for the duration, not the read-only backup user.
#   ./scripts/restore.sh backups/<stamp> [--dry-run] [--tables a,b] [--create-missing] [--ingest-db-to PATH --force]
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 scripts/backup.py restore "$@"
