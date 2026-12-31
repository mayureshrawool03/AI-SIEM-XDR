#!/bin/sh
# Same life-cycle check as test-agent-packages-docker.sh, but with a REAL systemd as PID 1 in a privileged throw-away container, so the systemd path of the installer is what runs
# (useradd, unit file, enrollment as the siem-agent user, enable/restart, hardening options). Needs Docker Desktop able to run systemd (cgroup v2); if the container cannot boot systemd it says so.
#   sh scripts/test-agent-packages-systemd.sh [dist/agent-<version>]
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
DIR=${1:-$(ls -d "$HERE"/dist/agent-* | sort -V | tail -n 1)}
DIR=$(cd "$DIR" && pwd)      # docker needs an absolute path for a bind mount
DEB=$(ls "$DIR"/siem-agent_*_all.deb | head -n 1)
[ -f "$DEB" ] || { echo "no .deb in $DIR"; exit 2; }
NAME=siem-agent-systemd-test-$$
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
# a small image with systemd, built once and cached by Docker
printf 'FROM debian:12-slim\nRUN apt-get update -qq && apt-get install -y -qq systemd >/dev/null\nCMD ["/lib/systemd/systemd"]\n' | docker build -q -t siem-agent-systemd-test - >/dev/null
docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
  -v "$DIR":/pkg:ro -v "$HERE/backend/tests/fake_ingest.py":/t/fake_ingest.py:ro -v "$HERE/scripts/agent-lifecycle-check.sh":/t/check.sh:ro \
  siem-agent-systemd-test >/dev/null
i=0; while [ $i -lt 90 ]; do
  S=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  case $S in running|degraded) break;; esac
  i=$((i+2)); sleep 2
done
case ${S:-} in running|degraded) ;; *) echo "systemd did not boot in the container (state: ${S:-none}); this host cannot run the systemd test"; exit 3;; esac
docker exec -e DEB="/pkg/$(basename "$DEB")" "$NAME" sh /t/check.sh
