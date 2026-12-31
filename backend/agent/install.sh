#!/bin/sh
# Installs or upgrades the agent on Linux. Run as root.
#
#   new host:   SIEM_ENROLL_TOKEN=enr_xxx sh install.sh --server https://siem.example.internal:8482 --ca /path/ca.pem [--python /usr/bin/python3]
#               (without SIEM_ENROLL_TOKEN the token is asked for with the input hidden; it is deliberately not an option, so it never reaches the process list)
#   upgrade:    sh install.sh            (a host that is already enrolled keeps its configuration, identity and unsent data; no token is needed)
#
# Everything is checked BEFORE anything on the host is changed: Python, the new agent, the CA file and the TLS policy. The last step proves the result:
# the agent's own --status must report that the server accepts its credential, or this script says what is wrong and exits with 4.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
APP=/opt/siem-agent; CONF=/etc/siem-agent; STATE=/var/lib/siem-agent
UNIT=/etc/systemd/system/siem-agent.service
SERVER=""; CA=""; TOKEN=""; PY=""
die() { echo "ERROR: $*" >&2; exit "${RC:-2}"; }
while [ $# -gt 0 ]; do
  case $1 in
    --server|--ca|--token|--python) [ $# -ge 2 ] || die "$1 needs a value"
      case $1 in --server) SERVER=$2;; --ca) CA=$2;; --token) TOKEN=$2;; --python) PY=$2;; esac; shift 2;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) die "unknown option: $1 (see --help)";;
  esac
done
[ "$(uname -s)" = Linux ] || die "this installer is for Linux (macOS: install-macos.sh, Windows: install-windows.ps1)"
[ "$(id -u)" = 0 ] || die "run as root: sudo sh $0 ..."
for f in siem_agent.py siem-agent.service config.example.json; do [ -f "$HERE/$f" ] || die "$f is missing next to the installer"; done

# ---- Python: the one given, else the one a previous install used, else the first found
if [ -z "$PY" ] && [ -f "$UNIT" ]; then PY=$(sed -n 's#^ExecStart=\([^ ]*\) .*siem_agent\.py.*#\1#p' "$UNIT" | head -n 1); [ -x "$PY" ] || PY=""; fi
if [ -z "$PY" ] && [ -f /etc/init.d/siem-agent ]; then PY=$(sed -n 's#^PY=\(/[^ ]*\)$#\1#p' /etc/init.d/siem-agent | head -n 1); [ -x "$PY" ] || PY=""; fi
[ -n "$PY" ] || PY=$(command -v python3 || command -v python2.7 || command -v python || true)
[ -n "$PY" ] || die "no Python found. Install python3 (or pass --python /path/to/python); the agent needs Python 2.7.9+ or 3.4+ with the ssl module."
PY=$(command -v "$PY") || die "that Python was not found: $PY"
case $PY in /*) ;; *) PY=$(cd "$(dirname "$PY")" && pwd)/$(basename "$PY");; esac
case $PY in *[!A-Za-z0-9._/+-]*) die "the Python path may contain only letters, digits and . _ / + -: $PY";; esac
# run from / so that no file in the current folder can be imported by a root process
(cd / && "$PY" -c 'import sys, ssl; sys.exit(0 if sys.version_info >= (2, 7) else 1)') >/dev/null 2>&1 || die "$PY cannot run the agent (needs Python 2.7.9+ or 3.4+ with the ssl module)"
echo "Using $PY ($(cd / && "$PY" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])'))"
NEWVER=$(cd / && "$PY" "$HERE/siem_agent.py" --version 2>&1) || die "the agent in $HERE does not start on this Python: $NEWVER"
OLDVER=""; [ -f "$APP/siem_agent.py" ] && OLDVER=$(cd / && "$PY" "$APP/siem_agent.py" --version 2>/dev/null || true)

# ---- new host or upgrade
ENROLLED=0; [ -s "$STATE/identity.json" ] && ENROLLED=1
if [ "$ENROLLED" = 1 ]; then
  echo "This host is already enrolled: upgrading ($([ -n "$OLDVER" ] && echo "$OLDVER" || echo "previous version unknown") -> $NEWVER). Configuration, identity and unsent data are kept."
  [ -z "$SERVER$TOKEN" ] || echo "note: --server and the token are ignored on an enrolled host. To enroll again: sh uninstall.sh --purge, revoke the old agent in the console, then install again."
  SERVER=""; TOKEN=""
  [ -f "$CONF/config.json" ] || die "the host is enrolled but $CONF/config.json is missing. Restore it, or run: sh uninstall.sh --purge and enroll again."
  CA_CHECK=${CA:-$CONF/ca.pem}
else
  [ -n "$SERVER" ] || die "--server https://host:8482 is required on a new host"
  [ -n "$CA" ] || { [ -f "$HERE/ca.pem" ] && CA="$HERE/ca.pem"; } || true      # a package built with --ca carries the server's PUBLIC certificate
  [ -n "$CA" ] || die "--ca /path/to/server-ca.pem is required on a new host"
  CA_CHECK=$CA
  [ -n "$TOKEN" ] || TOKEN=${SIEM_ENROLL_TOKEN:-}
  if [ -z "$TOKEN" ]; then
    (: < /dev/tty) 2>/dev/null || die "no token: set SIEM_ENROLL_TOKEN for this command (there is no terminal to ask on)"
    OLD_STTY=$(stty -g < /dev/tty); trap 'stty "$OLD_STTY" < /dev/tty' EXIT; trap 'exit 130' INT TERM
    printf 'Enrollment token (input hidden): ' > /dev/tty; stty -echo < /dev/tty
    IFS= read -r TOKEN < /dev/tty || TOKEN=""
    stty "$OLD_STTY" < /dev/tty; trap - EXIT INT TERM; printf '\n' > /dev/tty
  fi
  TOKEN=$(printf '%s' "$TOKEN" | tr -d ' \t\r\n')
  [ -n "$TOKEN" ] || die "an enrollment token is required"
  SERVER=${SERVER%/}
  printf '%s\n' "$SERVER" | grep -Eq '^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$' || die "--server must look like https://host:8482 (the agent never uses plain HTTP)"
fi
[ -f "$CA_CHECK" ] || die "CA file not found: $CA_CHECK"
grep -q "BEGIN CERTIFICATE" "$CA_CHECK" || die "$CA_CHECK is not a PEM certificate"
if grep -q "PRIVATE KEY" "$CA_CHECK"; then die "$CA_CHECK contains a private key. Give only the server's public CA certificate."; fi
echo "Checking the TLS policy on this Python..."
(cd / && SIEM_CA_FILE="$CA_CHECK" "$PY" "$HERE/siem_agent.py" --config /nonexistent-siem-agent.json --check-tls) || { RC=3; die "this Python cannot meet the agent's TLS policy (TLS 1.2+ with certificate and host-name checks, no fallback). Use another Python with --python."; }

# ---- from here on the host is changed
umask 022
SYSTEMD=0; if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then SYSTEMD=1; fi
if [ "$SYSTEMD" = 1 ]; then
  command -v useradd >/dev/null 2>&1 || id siem-agent >/dev/null 2>&1 || die "useradd is not available: create the system user siem-agent first"
  id siem-agent >/dev/null 2>&1 || useradd -r -s "$(command -v nologin || echo /usr/sbin/nologin)" -d "$STATE" -M siem-agent
fi
mkdir -p "$APP" "$CONF" "$STATE"
if ! [ "$HERE/siem_agent.py" -ef "$APP/siem_agent.py" ]; then
  cp "$HERE/siem_agent.py" "$APP/siem_agent.py.new" && chmod 755 "$APP/siem_agent.py.new" && mv -f "$APP/siem_agent.py.new" "$APP/siem_agent.py"
fi
chmod 755 "$APP"; chmod 755 "$CONF"; chmod 700 "$STATE"
if [ -n "$CA" ] && ! [ "$CA" -ef "$CONF/ca.pem" ]; then cp "$CA" "$CONF/ca.pem"; fi
[ -f "$CONF/ca.pem" ] && chmod 644 "$CONF/ca.pem"
if [ ! -f "$CONF/config.json" ]; then
  esc=$(printf '%s' "$SERVER" | sed 's/[&#\\]/\\&/g')
  sed "s#https://siem.example.internal:8482#$esc#" "$HERE/config.example.json" > "$CONF/config.json"
fi
chmod 640 "$CONF/config.json"

if [ "$SYSTEMD" = 1 ]; then
  chown -R siem-agent "$STATE"; chgrp siem-agent "$CONF/config.json"
  # only groups this host has (RHEL-family hosts have no systemd-journal group on some releases, and a missing group makes systemd refuse to start the unit)
  GROUPS_OK=""; for g in adm systemd-journal; do if getent group "$g" >/dev/null 2>&1; then GROUPS_OK="$GROUPS_OK $g"; fi; done
  if [ -n "$GROUPS_OK" ]; then GL="SupplementaryGroups=${GROUPS_OK# }"; else GL="# no adm / systemd-journal group on this host"; fi
  sed -e "s|^ExecStart=/usr/bin/python3 |ExecStart=$PY |" -e "s|^SupplementaryGroups=.*|$GL|" "$HERE/siem-agent.service" > "$UNIT.new" && chmod 644 "$UNIT.new" && mv -f "$UNIT.new" "$UNIT"
  if [ "$ENROLLED" = 0 ]; then
    echo "Enrolling..."
    RCE=0
    SIEM_STATE_DIR="$STATE" SIEM_ENROLL_TOKEN="$TOKEN" SIEM_CA_FILE="$CONF/ca.pem" SIEM_SERVER_URL="$SERVER" \
      su -m -s /bin/sh siem-agent -c "cd / && exec $PY $APP/siem_agent.py --config $CONF/config.json --enroll" || RCE=$?
    unset TOKEN SIEM_ENROLL_TOKEN
    [ "$RCE" = 0 ] || { RC=5; die "enrollment failed (exit $RCE). Read the message above: a wrong, used or expired token, a server name that the certificate does not cover, or a blocked port. Nothing is running; fix it and run this again."; }
  fi
  systemctl daemon-reload
  systemctl enable siem-agent >/dev/null 2>&1 || true
  systemctl restart siem-agent
  echo "service: systemd (siem-agent.service)"
else
  if [ "$ENROLLED" = 0 ]; then
    echo "Enrolling..."
    RCE=0
    SIEM_STATE_DIR="$STATE" SIEM_ENROLL_TOKEN="$TOKEN" SIEM_CA_FILE="$CONF/ca.pem" SIEM_SERVER_URL="$SERVER" "$PY" "$APP/siem_agent.py" --config "$CONF/config.json" --enroll || RCE=$?
    unset TOKEN SIEM_ENROLL_TOKEN
    [ "$RCE" = 0 ] || { RC=5; die "enrollment failed (exit $RCE). Read the message above; nothing is running."; }
  fi
  cp "$HERE/siem-agent.initd" /etc/init.d/siem-agent; chmod 755 /etc/init.d/siem-agent
  sed "s#^PY=.*#PY=$PY#" /etc/init.d/siem-agent > /etc/init.d/siem-agent.new && chmod 755 /etc/init.d/siem-agent.new && mv -f /etc/init.d/siem-agent.new /etc/init.d/siem-agent
  # this service writes its own log file: keep it bounded
  if [ -d /etc/logrotate.d ]; then printf '/var/log/siem-agent.log {\n    weekly\n    rotate 4\n    size 5M\n    missingok\n    notifempty\n    copytruncate\n    compress\n}\n' > /etc/logrotate.d/siem-agent; fi
  (command -v chkconfig >/dev/null 2>&1 && chkconfig --add siem-agent) || (command -v update-rc.d >/dev/null 2>&1 && update-rc.d siem-agent defaults >/dev/null 2>&1) || true
  /etc/init.d/siem-agent restart
  echo "service: SysV init (/etc/init.d/siem-agent), running as root"
fi

# ---- prove it: the agent's own health check, with a few tries while it starts
echo "Verifying (the server must accept this agent's credential)..."
OK=0; i=0
while [ $i -lt 12 ]; do
  if OUT=$(cd / && "$PY" "$APP/siem_agent.py" --config "$CONF/config.json" --status 2>&1); then OK=1; break; fi
  i=$((i+1)); sleep 3
done
printf '%s\n' "$OUT"
if [ "$OK" = 1 ]; then echo "Installed: $NEWVER is running and reporting. It should appear in the console under Hosts within a minute."; exit 0; fi
if [ "$SYSTEMD" = 1 ]; then HINT="systemctl status siem-agent; journalctl -u siem-agent -n 50"; else HINT="/etc/init.d/siem-agent status; tail -n 50 /var/log/siem-agent.log"; fi
echo "WARNING: the agent is installed but is NOT confirmed healthy. See the lines marked PROBLEM above. Look at: $HINT" >&2
exit 4
