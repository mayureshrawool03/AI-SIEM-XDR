#!/bin/sh
# Removes the agent from Linux. Run as root.
#   sh uninstall.sh            removes the program and the service; KEEPS /etc/siem-agent (configuration) and /var/lib/siem-agent (identity and unsent data),
#                              so a later install on this host continues as the same agent without a new token
#   sh uninstall.sh --purge    also deletes configuration, identity, unsent data, the log and the siem-agent user (the host must be enrolled again)
#   --service-only             stops and unregisters the service but leaves /opt/siem-agent (used by the .deb and .rpm packages, which own those files)
# Also revoke the agent in the console (Administration > Agents): removing it here does not tell the server.
set -u
PURGE=0; SVC_ONLY=0
for a in "$@"; do case $a in --purge) PURGE=1;; --service-only) SVC_ONLY=1;; -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; *) echo "unknown option: $a" >&2; exit 2;; esac; done
[ "$(id -u)" = 0 ] || { echo "ERROR: run as root: sudo sh $0" >&2; exit 2; }
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now siem-agent >/dev/null 2>&1 || true
fi
[ -x /etc/init.d/siem-agent ] && /etc/init.d/siem-agent stop >/dev/null 2>&1
(command -v chkconfig >/dev/null 2>&1 && chkconfig --del siem-agent) >/dev/null 2>&1 || (command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f siem-agent remove >/dev/null 2>&1) || true
rm -f /etc/systemd/system/siem-agent.service /etc/systemd/system/siem-agent.service.new /etc/init.d/siem-agent /etc/init.d/siem-agent.new /etc/logrotate.d/siem-agent /var/run/siem-agent.pid
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
[ "$SVC_ONLY" = 1 ] || rm -rf /opt/siem-agent
if [ "$PURGE" = 1 ]; then
  rm -rf /var/lib/siem-agent /etc/siem-agent
  rm -f /var/log/siem-agent.log /var/log/siem-agent.log.*
  userdel siem-agent >/dev/null 2>&1 || true
  echo "agent removed; configuration, identity, unsent data and the siem-agent user deleted"
else
  echo "agent removed; configuration and identity kept in /etc/siem-agent and /var/lib/siem-agent (use --purge to delete them)"
fi
