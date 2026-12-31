#!/bin/sh
# Removes the agent from macOS. Run as root.
#   sudo sh uninstall-macos.sh            removes the program and the launchd service; keeps the configuration and the identity (a later install continues as the same agent)
#   sudo sh uninstall-macos.sh --purge    also deletes configuration, identity, unsent data and logs (the Mac must then be enrolled again)
#   --service-only                        leaves /opt/siem-agent in place (used by the .pkg)
# Also revoke the agent in the console (Administration > Agents): removing it here does not tell the server.
[ "$(id -u)" = "0" ] || { echo "ERROR: run as root: sudo sh $0" >&2; exit 2; }
PURGE=0; SVC_ONLY=0
for a in "$@"; do case $a in --purge) PURGE=1;; --service-only) SVC_ONLY=1;; *) echo "unknown option: $a" >&2; exit 2;; esac; done
launchctl bootout system/com.siem.agent >/dev/null 2>&1 || true
rm -f /Library/LaunchDaemons/com.siem.agent.plist /etc/newsyslog.d/siem-agent.conf
[ "$SVC_ONLY" = 1 ] || rm -rf /opt/siem-agent
if [ "$PURGE" = 1 ]; then rm -rf /etc/siem-agent /var/lib/siem-agent; rm -f /var/log/siem-agent.log* /var/log/siem-agent.out.log*; echo "agent removed; configuration, identity, unsent data and logs deleted"; else echo "agent removed; configuration and identity kept in /etc/siem-agent and /var/lib/siem-agent (use --purge to delete them)"; fi
