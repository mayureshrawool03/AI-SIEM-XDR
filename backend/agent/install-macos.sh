#!/bin/sh
# Installs or upgrades the agent on macOS as a launchd daemon. Run as root:
#   new Mac:  sudo SIEM_ENROLL_TOKEN=enr_xxx ./install-macos.sh --server https://siem.example.internal:8482 --ca ./ca.pem [--python /usr/bin/python3]
#             (without SIEM_ENROLL_TOKEN the token is asked for with the input hidden; --token still works but puts it in the process list)
#   upgrade:  sudo ./install-macos.sh        (a Mac that is already enrolled keeps its configuration, identity and unsent data; no token needed)
# Needs Python 3.8+ (Xcode Command Line Tools, python.org or Homebrew). The agent runs as root: reading the unified log for authentication events (`log show`),
# every process's sockets (`lsof`) and protected files all need it. On recent macOS, grant the Python you use "Full Disk Access" if file-integrity paths are protected.
set -e
[ "$(uname -s)" = "Darwin" ] || { echo "this installer is for macOS"; exit 2; }
[ "$(id -u)" = "0" ] || { echo "run as root: sudo $0 ..."; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
SERVER=""; CA=""; TOKEN=""; PY=""
while [ $# -gt 0 ]; do case $1 in --server) SERVER=$2; shift 2;; --ca) CA=$2; shift 2;; --token) TOKEN=$2; shift 2;; --python) PY=$2; shift 2;; *) echo "unknown $1"; exit 2;; esac; done
ENROLLED=0; [ -s /var/lib/siem-agent/identity.json ] && ENROLLED=1
if [ "$ENROLLED" = 1 ]; then
  echo "This Mac is already enrolled: upgrading. Configuration, identity and unsent data are kept."
  [ -z "$SERVER$TOKEN" ] || echo "note: --server and the token are ignored on an enrolled Mac. To enroll again: sudo sh uninstall-macos.sh --purge, revoke the old agent in the console, then install again."
  SERVER=""; TOKEN=""
  [ -f /etc/siem-agent/config.json ] || { echo "the Mac is enrolled but /etc/siem-agent/config.json is missing: run uninstall-macos.sh --purge and enroll again"; exit 2; }
  [ -n "$CA" ] || CA=/etc/siem-agent/ca.pem
else
  [ -n "$TOKEN" ] || TOKEN=${SIEM_ENROLL_TOKEN:-}     # preferred: the token in the environment keeps it out of the process list and shell history
  if [ -z "$TOKEN" ] && (: < /dev/tty) 2>/dev/null; then
    OLD_STTY=$(stty -g < /dev/tty); trap 'stty "$OLD_STTY" < /dev/tty' EXIT; trap 'exit 130' INT TERM
    printf 'Enrollment token (input hidden): ' > /dev/tty; stty -echo < /dev/tty
    IFS= read -r TOKEN < /dev/tty || TOKEN=""
    stty "$OLD_STTY" < /dev/tty; trap - EXIT INT TERM; printf '\n' > /dev/tty
  fi
  TOKEN=$(printf '%s' "$TOKEN" | tr -d ' \t\r\n')
  [ -n "$CA" ] || [ ! -f "$HERE/ca.pem" ] || CA="$HERE/ca.pem"      # a package built with --ca carries the server's PUBLIC certificate
  [ -n "$SERVER" ] && [ -n "$CA" ] && [ -n "$TOKEN" ] || { echo "need --server --ca and a token (the SIEM_ENROLL_TOKEN environment variable, or typed when asked)"; exit 2; }
  case $SERVER in https://*) ;; *) echo "--server must start with https:// (the agent never uses plain HTTP)"; exit 2;; esac
fi
[ -f "$CA" ] || { echo "CA file not found: $CA"; exit 2; }
grep -q "BEGIN CERTIFICATE" "$CA" || { echo "$CA is not a PEM certificate"; exit 2; }
if grep -q "PRIVATE KEY" "$CA"; then echo "$CA contains a private key: give only the server's public CA certificate"; exit 2; fi
# an upgrade keeps the interpreter the existing service uses unless --python says otherwise
if [ -z "$PY" ] && [ -f /Library/LaunchDaemons/com.siem.agent.plist ]; then PY=$(/usr/bin/plutil -extract ProgramArguments.0 raw -o - /Library/LaunchDaemons/com.siem.agent.plist 2>/dev/null || true); [ -x "$PY" ] || PY=""; fi
# macOS: prefer Apple's Python (Command Line Tools). It is owned by root; a Homebrew or user install can be modified without root, and the agent runs it AS ROOT.
if [ -z "$PY" ] && xcode-select -p >/dev/null 2>&1 && (cd / && /usr/bin/python3 -c 'import sys, ssl; sys.exit(0 if sys.version_info >= (3, 8) else 1)') >/dev/null 2>&1; then PY=/usr/bin/python3; fi
if [ -z "$PY" ]; then PY=$(command -v python3 || true); fi
[ -n "$PY" ] || { echo "python3 not found. Install the Xcode Command Line Tools (xcode-select --install), python.org Python, or Homebrew python."; exit 2; }
# the /usr/bin/python3 stub opens an installer dialog when the Command Line Tools are missing: make sure it really runs
case $PY in /*) ;; *) PY=$(command -v "$PY") || { echo "that Python was not found"; exit 2; }; case $PY in /*) ;; *) PY="$(pwd)/$PY";; esac;; esac
CA=$(cd "$(dirname "$CA")" && pwd)/$(basename "$CA")
# "python -c" puts the CURRENT folder on the import path: run it from / so a file planted where the installer was started (say ssl.py in Downloads) is never imported by root
(cd / && "$PY" -c 'import sys, ssl; assert sys.version_info >= (3, 8); print("Using", sys.executable, sys.version.split()[0], ssl.OPENSSL_VERSION)') || { echo "this Python cannot run the agent (3.8+ with ssl needed)"; exit 3; }
# warn when the interpreter the root service will run can be changed without root (it, or a folder above it, is not owned by root or is writable by others)
WEAK=$(cd / && "$PY" -c '
import os, sys
for start in (sys.argv[1], os.path.realpath(sys.executable)):
    p = start
    while True:
        st = os.lstat(p)
        if st.st_uid != 0 or (st.st_mode & 0o022 and not os.path.islink(p)):
            print(p)
            sys.exit(0)
        if p == os.path.dirname(p):
            break
        p = os.path.dirname(p)
' "$PY") || WEAK=""
if [ -n "$WEAK" ]; then
  echo "WARNING: the agent runs as root with $PY, but $WEAK can be changed without root." >&2
  echo "WARNING: anyone who can change it can run code as root. Prefer a root-owned Python: install the Command Line Tools (xcode-select --install) and pass --python /usr/bin/python3" >&2
fi
mkdir -p /opt/siem-agent /etc/siem-agent /var/lib/siem-agent
[ "$HERE/siem_agent.py" -ef /opt/siem-agent/siem_agent.py ] || cp "$HERE/siem_agent.py" /opt/siem-agent/siem_agent.py
chmod 755 /opt/siem-agent && chmod 644 /opt/siem-agent/siem_agent.py
[ "$CA" -ef /etc/siem-agent/ca.pem ] || cp "$CA" /etc/siem-agent/ca.pem
chmod 644 /etc/siem-agent/ca.pem
chmod 700 /var/lib/siem-agent
if [ ! -f /etc/siem-agent/config.json ]; then
  ESC=$(printf '%s' "$SERVER" | sed 's/[&#\\]/\\&/g')
  sed "s#https://siem.example.internal:8482#$ESC#" "$HERE/config.macos.example.json" > /etc/siem-agent/config.json
fi
chown root:wheel /etc/siem-agent/config.json && chmod 600 /etc/siem-agent/config.json
echo "Checking the TLS policy on this Python..."
(cd / && "$PY" /opt/siem-agent/siem_agent.py --config /etc/siem-agent/config.json --check-tls) || { echo "TLS policy not satisfiable: not enrolling."; exit 3; }
if [ "$ENROLLED" = 0 ]; then
  echo "Enrolling..."
  (cd / && SIEM_STATE_DIR=/var/lib/siem-agent SIEM_ENROLL_TOKEN="$TOKEN" "$PY" /opt/siem-agent/siem_agent.py --config /etc/siem-agent/config.json --enroll) || { echo "enrollment failed: read the message above (token wrong, used or expired; server name not in the certificate; port blocked). Nothing is running."; exit 5; }
  TOKEN=""
fi
cat > /Library/LaunchDaemons/com.siem.agent.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siem.agent</string>
  <key>ProgramArguments</key>
  <array><string>$PY</string><string>/opt/siem-agent/siem_agent.py</string><string>--config</string><string>/etc/siem-agent/config.json</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>/var/log/siem-agent.out.log</string>
  <key>StandardErrorPath</key><string>/var/log/siem-agent.out.log</string>
</dict>
</plist>
PLIST
chown root:wheel /Library/LaunchDaemons/com.siem.agent.plist && chmod 644 /Library/LaunchDaemons/com.siem.agent.plist
# The agent writes and rotates /var/log/siem-agent.log itself (2 MB, 5 files). launchd keeps its own output file open, so newsyslog cannot rotate that one:
# it only receives what the agent could not log (a crash trace). An older installer's newsyslog entry for the agent log would rotate a file the agent holds open: remove it.
rm -f /etc/newsyslog.d/siem-agent.conf
/usr/bin/plutil -lint /Library/LaunchDaemons/com.siem.agent.plist >/dev/null || { echo "the service definition is not valid: /Library/LaunchDaemons/com.siem.agent.plist"; exit 6; }
launchctl bootout system/com.siem.agent >/dev/null 2>&1 || true
# bootout returns before the old service has gone; loading the new one at that moment fails with "Bootstrap failed: 5: Input/output error". Wait for it to leave, then retry the load.
i=0; while launchctl print system/com.siem.agent >/dev/null 2>&1 && [ $i -lt 15 ]; do i=$((i+1)); sleep 1; done
n=0; until launchctl bootstrap system /Library/LaunchDaemons/com.siem.agent.plist 2>/tmp/siem-agent-bootstrap.err; do
  n=$((n+1)); [ $n -lt 5 ] || { echo "launchctl could not load the service: $(cat /tmp/siem-agent-bootstrap.err)"; echo "The program and configuration are installed. Try again with: sudo sh $0"; exit 6; }
  launchctl bootout system/com.siem.agent >/dev/null 2>&1 || true; sleep 3
done
launchctl enable system/com.siem.agent
launchctl kickstart -k system/com.siem.agent
echo "Verifying (the server must accept this agent's credential)..."
OK=0; i=0
while [ $i -lt 12 ]; do
  if OUT=$(cd / && "$PY" /opt/siem-agent/siem_agent.py --config /etc/siem-agent/config.json --status 2>&1); then OK=1; break; fi
  i=$((i+1)); sleep 3
done
printf '%s\n' "$OUT"
if [ "$OK" = 1 ]; then echo "Installed: the agent is running and reporting. It should appear in the console under Hosts within a minute."; exit 0; fi
echo "WARNING: installed but NOT confirmed healthy. See the lines marked PROBLEM above. Look at:  sudo launchctl print system/com.siem.agent | head    and    tail -n 50 /var/log/siem-agent.log" >&2
exit 4
