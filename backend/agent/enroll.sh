#!/bin/sh
# Enrolls this Linux or macOS machine: checks the machine and the server first, then runs the platform installer next to this script.
#
#   sudo sh enroll.sh [--server https://host:8482] [--server-ip 10.0.0.5] [--ca /path/ca.pem] [--python /path/python3]
#   sh enroll.sh --check        checks only: needs no root and no token, changes nothing
#   sudo sh enroll.sh --hosts-only     only add or correct the /etc/hosts entry (for a machine that is already enrolled)
#
# --server, --server-ip and --ca default to server.conf and ca.pem next to this script (scripts/make-enroll-kit.sh writes both).
# With a server IP, the line "<ip> <server name>" is added to /etc/hosts during enrollment, after the server's certificate has been checked.
# The one-time token is asked for with the input hidden. For unattended use set SIEM_ENROLL_TOKEN from a secret store.
# It is deliberately not a command-line option, so it does not land in shell history or the process list.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SERVER=""; CA=""; PY=""; CHECK=0; SERVER_IP=""; HOSTS_ONLY=0
HOSTS_FILE=/etc/hosts

die() { echo "ERROR: $*" >&2; exit 1; }
usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case $1 in
    --server|--server-ip|--ca|--python)
      [ $# -ge 2 ] || die "$1 needs a value"
      case $1 in --server) SERVER=$2;; --server-ip) SERVER_IP=$2;; --ca) CA=$2;; --python) PY=$2;; esac
      shift 2;;
    --check) CHECK=1; shift;;
    --hosts-only) HOSTS_ONLY=1; shift;;
    -h|--help) usage; exit 0;;
    *) die "unknown option. Run: sh enroll.sh --help (the token is never an option)";;
  esac
done

case $(uname -s) in
  Linux)  INSTALLER=install.sh; UNINSTALLER=uninstall.sh; NEEDED="siem_agent.py install.sh siem-agent.service siem-agent.initd config.example.json";;
  Darwin) INSTALLER=install-macos.sh; UNINSTALLER=uninstall-macos.sh; NEEDED="siem_agent.py install-macos.sh config.macos.example.json";;
  *) die "unsupported operating system. Use enroll.ps1 on Windows.";;
esac
for f in $NEEDED; do [ -f "$HERE/$f" ] || die "missing file next to enroll.sh: $f"; done

# server.conf is read as text, never executed
conf() { [ -f "$HERE/server.conf" ] && sed -n "s/^$1=//p" "$HERE/server.conf" | head -n 1 | tr -d '\r' || true; }
CONF_URL=$(conf SERVER_URL); CONF_URL=${CONF_URL%/}
[ -n "$SERVER" ] || SERVER=$CONF_URL
[ -n "$SERVER" ] || die "no server address: pass --server https://host:8482"
SERVER=${SERVER%/}
printf '%s\n' "$SERVER" | grep -Eq '^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$' || die "the server address must look like https://host:8482"
# the IP in server.conf belongs to the server in server.conf: it is not used for another address given with --server
if [ -z "$SERVER_IP" ] && [ "$SERVER" = "$CONF_URL" ]; then SERVER_IP=$(conf SERVER_IP); fi
SERVER_NAME=$(printf '%s' "$SERVER" | sed -e 's#^https://##' -e 's#:[0-9]*$##' | tr 'A-Z' 'a-z')

# >>> hosts file helpers
HOSTS_MARK="added by KAVACH enrollment"
valid_ip() {
  case $1 in
    *:*) printf '%s\n' "$1" | grep -Eq '^[0-9A-Fa-f:.]{2,45}$';;
    *) printf '%s\n' "$1" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$';;
  esac
}
# hosts_state FILE IP NAME -> present | absent | update (our own line has an old IP) | conflict <ip> (someone else mapped the name elsewhere)
hosts_state() {
  awk -v ip="$2" -v name="$3" -v mark="$HOSTS_MARK" '
    { line = $0; ours = index(line, mark) > 0; sub(/#.*/, "", line); n = split(line, f, /[ \t\r]+/); first = (f[1] == "") ? 2 : 1
      for (i = first + 1; i <= n; i++) if (tolower(f[i]) == name) { if (f[first] == ip) have = 1; else if (ours) stale = 1; else if (other == "") other = f[first] } }
    END { if (other != "") print "conflict " other; else if (stale) print "update"; else if (have) print "present"; else print "absent" }' "$1"
}
# hosts_apply FILE IP NAME: leaves exactly one correct entry. Another person's line is never changed.
hosts_apply() {
  state=$(hosts_state "$1" "$2" "$3")
  case $state in
    present) echo "Hosts entry already there: $2 $3"; return 0;;
    conflict*) die "$1 already points $3 to ${state#conflict }, not to $2. That line was not added by this script, so it was not changed. Correct or remove it, then run again.";;
  esac
  [ -e "$1.kavach-backup" ] || cp -p "$1" "$1.kavach-backup" || die "cannot back up $1"
  tmp=$(mktemp) || die "cannot make a temporary file"
  # every line is kept except an older line of our own for this name; then the new one is added
  awk -v name="$3" -v mark="$HOSTS_MARK" 'index($0, mark) > 0 { line = $0; sub(/#.*/, "", line); n = split(line, f, /[ \t\r]+/); for (i = 2; i <= n; i++) if (tolower(f[i]) == name) next } { print }' "$1" > "$tmp" || { rm -f "$tmp"; die "cannot read $1"; }
  printf '%s %s # %s\n' "$2" "$3" "$HOSTS_MARK" >> "$tmp"
  cat "$tmp" > "$1" || { rm -f "$tmp"; die "cannot write $1 (the original is in $1.kavach-backup)"; }      # written in place: owner and permissions stay
  rm -f "$tmp"
  [ "$(hosts_state "$1" "$2" "$3")" = present ] || die "the hosts entry could not be verified in $1"
  echo "Hosts entry added: $2 $3 (previous file saved as $1.kavach-backup)"
}
# <<< hosts file helpers

if [ -n "$SERVER_IP" ]; then
  valid_ip "$SERVER_IP" || die "the server IP is not a valid IP address: $SERVER_IP"
  case $SERVER_NAME in \[*) die "the server address is already an IP address: no hosts entry applies";; esac
  if valid_ip "$SERVER_NAME"; then die "the server address is already an IP address: no hosts entry applies"; fi
fi
if [ "$HOSTS_ONLY" = 1 ]; then
  [ -n "$SERVER_IP" ] || die "no server IP: pass --server-ip, or build the kit with --server-ip"
  [ "$(id -u)" = 0 ] || die "run with sudo: sudo sh enroll.sh --hosts-only"
  hosts_apply "$HOSTS_FILE" "$SERVER_IP" "$SERVER_NAME"
  if [ "$(uname -s)" = Darwin ]; then dscacheutil -flushcache 2>/dev/null || true; killall -HUP mDNSResponder 2>/dev/null || true; fi
  exit 0
fi

[ -n "$CA" ] || CA="$HERE/ca.pem"
[ -f "$CA" ] || die "CA certificate not found: $CA"
CA=$(cd "$(dirname "$CA")" && pwd)/$(basename "$CA")
if grep -q "PRIVATE KEY" "$CA"; then die "$CA contains a private key. Use only the public CA certificate and remove that file from this machine."; fi
grep -q "BEGIN CERTIFICATE" "$CA" || die "$CA is not a PEM certificate"

if [ "$CHECK" = 0 ] && [ "$(id -u)" != 0 ]; then die "run with sudo: sudo sh enroll.sh"; fi

# an existing agent keeps its old server settings and identity, so installing over it would not enroll again (and could replace its CA)
FOUND=""
for p in /etc/siem-agent /var/lib/siem-agent /opt/siem-agent /Library/LaunchDaemons/com.siem.agent.plist /etc/systemd/system/siem-agent.service /etc/init.d/siem-agent; do
  if [ -e "$p" ]; then FOUND="$FOUND $p"; fi
done
if [ -n "$FOUND" ]; then
  echo "STOP: an agent (or part of one) is already on this machine:$FOUND" >&2
  echo "Nothing was changed. To enroll again: revoke the old agent in the console, run 'sudo sh $UNINSTALLER --purge'" >&2
  echo "(this deletes its identity, settings and unsent data), then run this script again with a new token." >&2
  exit 3
fi

# macOS: prefer the root-owned Command Line Tools Python (see install-macos.sh)
if [ -z "$PY" ] && [ "$(uname -s)" = Darwin ] && xcode-select -p >/dev/null 2>&1 && (cd / && /usr/bin/python3 -c 'import sys, ssl; sys.exit(0 if sys.version_info >= (3, 8) else 1)') >/dev/null 2>&1; then PY=/usr/bin/python3; fi
[ -n "$PY" ] || PY=$(command -v python3 || true)
[ -n "$PY" ] || die "python3 not found. Install Python 3.8+ (or pass --python /path/to/python)."
PY=$(command -v "$PY") || die "that Python was not found"
case $PY in /*) ;; *) PY=$(cd "$(dirname "$PY")" && pwd)/$(basename "$PY");; esac   # the service definition needs a full path
(cd / && "$PY" -c 'import sys, ssl; sys.exit(0 if sys.version_info >= (3, 8) or (2, 7, 9) <= sys.version_info < (3, 0) else 1)') >/dev/null 2>&1 \
  || die "$PY cannot run the agent (Python 3.8+ with ssl is needed)"

# TLS handshake with certificate and host name verification, using the AGENT'S OWN TLS policy, so a Python the agent would refuse fails here, before a token is asked for.
# Run from / so that no file in the current folder can be imported; -B writes no cache files into the kit.
echo "Checking the connection to $SERVER ..."
(cd / && "$PY" -B -c '
import socket, sys
sys.path.insert(0, sys.argv[3])
import siem_agent
try:
    from urllib.parse import urlparse
except ImportError:
    from urlparse import urlparse
u = urlparse(sys.argv[1])
try:
    ctx = siem_agent.make_ssl_context(sys.argv[2])
    raw = socket.create_connection((sys.argv[4] or u.hostname, u.port or 443), 10)
    ctx.wrap_socket(raw, server_hostname=u.hostname).close()
except Exception as e:
    sys.stderr.write("%s: %s\n" % (type(e).__name__, e))
    sys.exit(1)
' "$SERVER" "$CA" "$HERE" "$SERVER_IP") || die "cannot make a verified TLS connection. If the message above names TLSUnsupported, use another Python with --python. Otherwise check the address, the firewall (TCP port), that the certificate names this host, and that the CA file matches."
echo "Connection and certificate are OK${SERVER_IP:+ (tested at $SERVER_IP)}."

# a line that would send the agent somewhere else is found now, before a token is asked for
if [ -n "$SERVER_IP" ]; then
  HS=$(hosts_state "$HOSTS_FILE" "$SERVER_IP" "$SERVER_NAME")
  case $HS in
    conflict*) die "$HOSTS_FILE already points $SERVER_NAME to ${HS#conflict }, not to $SERVER_IP. That line was not added by this script. Correct or remove it, then run again.";;
    present) echo "Hosts entry: already there ($SERVER_IP $SERVER_NAME).";;
    *) if [ "$CHECK" = 1 ]; then echo "Hosts entry: '$SERVER_IP $SERVER_NAME' will be added during enrollment."; fi;;
  esac
fi

if [ "$CHECK" = 1 ]; then echo "All checks passed. Nothing was installed. (This does not test a token.)"; exit 0; fi

TOKEN=${SIEM_ENROLL_TOKEN:-}
if [ -z "$TOKEN" ]; then
  (: < /dev/tty) 2>/dev/null || die "no terminal to ask for the token: provide SIEM_ENROLL_TOKEN in the environment"
  OLD_STTY=$(stty -g < /dev/tty)
  trap 'stty "$OLD_STTY" < /dev/tty' EXIT
  trap 'exit 130' INT TERM
  printf 'Enrollment token (input hidden): ' > /dev/tty
  stty -echo < /dev/tty
  IFS= read -r TOKEN < /dev/tty || TOKEN=""
  stty "$OLD_STTY" < /dev/tty
  trap - EXIT INT TERM
  printf '\n' > /dev/tty
fi
TOKEN=$(printf '%s' "$TOKEN" | tr -d ' \t\r\n')
[ -n "$TOKEN" ] || die "an enrollment token is required"

umask 022   # the Linux service runs as an unprivileged user and must be able to read the installed files
if [ -n "$SERVER_IP" ]; then
  hosts_apply "$HOSTS_FILE" "$SERVER_IP" "$SERVER_NAME"      # before the installer: the agent finds the server by name
  if [ "$(uname -s)" = Darwin ]; then dscacheutil -flushcache 2>/dev/null || true; killall -HUP mDNSResponder 2>/dev/null || true; fi
fi
export SIEM_ENROLL_TOKEN="$TOKEN"
unset TOKEN
RC=0
sh "$HERE/$INSTALLER" --server "$SERVER" --ca "$CA" --python "$PY" || RC=$?
unset SIEM_ENROLL_TOKEN
if [ "$RC" != 0 ]; then
  echo "FAILED: the installer stopped (exit $RC); see its message above. It may have left a partial install." >&2
  echo "Before retrying run: sudo sh $UNINSTALLER --purge   then use a new token if this one was accepted." >&2
  exit "$RC"
fi

sleep 5
RUNNING=0
if [ "$(uname -s)" = Darwin ]; then
  if launchctl print system/com.siem.agent 2>/dev/null | grep -q 'state = running'; then RUNNING=1; fi
  LOGS="sudo tail -n 30 /var/log/siem-agent.log"
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  if systemctl is-active --quiet siem-agent; then RUNNING=1; fi
  LOGS="sudo journalctl -u siem-agent -n 30"
else
  if /etc/init.d/siem-agent status >/dev/null 2>&1; then RUNNING=1; fi
  LOGS="sudo /etc/init.d/siem-agent status"
fi
[ "$RUNNING" = 1 ] || { echo "WARNING: installed, but the service is not running. Check: $LOGS" >&2; exit 4; }
echo "Installed and the service is running. Logs: $LOGS"
echo "NOT YET CONFIRMED: in the console, check that this machine appears on Hosts and that its heartbeat keeps updating."
