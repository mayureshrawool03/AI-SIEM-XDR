#!/bin/sh
# Installs the built .deb in a throw-away Debian container and exercises the whole life cycle against a fake ingest server: install, enroll, report, upgrade, remove, reinstall, purge.
# Needs Docker and the debian:12-slim image (or network to pull it). Touches nothing outside the container.
#   sh scripts/test-agent-packages-docker.sh [dist/agent-<version>]
# It does NOT test systemd: a plain container has no init system, so the SysV service path is the one exercised (the systemd unit is checked by systemd-analyze in the same container).
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
DIR=${1:-$(ls -d "$HERE"/dist/agent-* | sort -V | tail -n 1)}
DIR=$(cd "$DIR" && pwd)      # docker needs an absolute path for a bind mount
DEB=$(ls "$DIR"/siem-agent_*_all.deb | head -n 1)
[ -f "$DEB" ] || { echo "no .deb in $DIR (python3 scripts/build_agent_packages.py first)"; exit 2; }
docker run --rm --init -v "$DIR":/pkg:ro -v "$HERE/backend/tests/fake_ingest.py":/t/fake_ingest.py:ro -v "$HERE/scripts/agent-lifecycle-check.sh":/t/check.sh:ro \
  -e DEB="/pkg/$(basename "$DEB")" debian:12-slim sh /t/check.sh
