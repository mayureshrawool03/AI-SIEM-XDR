#!/bin/sh
# Demo container entrypoint: drives a tiny REAL workload (log lines + file changes) and runs the REAL agent.
set -e
mkdir -p /data/demo/logs /data/demo/fim /data/state
touch /data/demo/logs/auth.log
[ -f /data/demo/fim/app.conf ] || echo "setting=1" > /data/demo/fim/app.conf
${PY_BIN:-python} /srv/agent/docker/workload.py &
exec ${PY_BIN:-python} /srv/agent/siem_agent.py --config /srv/agent/docker/config.json
