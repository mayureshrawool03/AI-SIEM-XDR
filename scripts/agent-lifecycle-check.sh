#!/bin/sh
# Runs INSIDE the throw-away container started by scripts/test-agent-packages-docker.sh. Not for use on a real host.
set -u
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ok   $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
expect_fail() { d=$1; shift; if "$@" >/dev/null 2>&1; then bad "$d (it succeeded)"; else ok "$d"; fi; }
wait_for() { i=0; while [ $i -lt "$2" ]; do if sh -c "$1" >/dev/null 2>&1; then return 0; fi; i=$((i+1)); sleep 1; done; return 1; }
export DEBIAN_FRONTEND=noninteractive
# the service manager of this container: systemd when it is PID 1 (docker run --privileged ... /lib/systemd/systemd), otherwise the SysV script
if [ -d /run/systemd/system ]; then MODE=systemd; else MODE=sysv; fi
echo "service manager under test: $MODE"
svc_running() { if [ "$MODE" = systemd ]; then systemctl is-active --quiet siem-agent; else /etc/init.d/siem-agent status; fi; }
svc_restart() { if [ "$MODE" = systemd ]; then systemctl restart siem-agent; else /etc/init.d/siem-agent restart; fi; }
svc_registered() { if [ "$MODE" = systemd ]; then [ -e /etc/systemd/system/siem-agent.service ]; else [ -e /etc/init.d/siem-agent ]; fi; }
echo "== prepare the container"
apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssl procps >/dev/null 2>&1 || { echo "cannot install openssl (network?)"; exit 2; }
mkdir -p /w && cd /w
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Lifecycle Test CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout srv.key -out srv.csr >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n' > ext.cnf
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out srv.pem >/dev/null 2>&1
# a second CA the server does NOT use: enrolling with it must fail
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Other CA" -keyout other.key -out other.pem >/dev/null 2>&1

echo "== install the package (python3 comes from its dependency)"
apt-get install -y -qq "$DEB" >/tmp/apt.log 2>&1 && ok "apt installs the .deb with its dependencies" || { bad "apt install"; tail -20 /tmp/apt.log; exit 1; }
PY=$(command -v python3)
python3 /t/fake_ingest.py --cert srv.pem --key srv.key --port 8482 --token enr_good --token enr_second --token enr_third --events-log /w/events.jsonl --state-file /w/agents.json >/w/srv.log 2>&1 &
wait_for "grep -q 'fake ingest' /w/srv.log" 10 && ok "fake ingest server is up" || { bad "fake ingest"; cat /w/srv.log; exit 1; }

echo "== package contents and permissions"
check "agent program is installed"        test -f /opt/siem-agent/siem_agent.py
check "program is not writable by others" sh -c '[ "$(stat -c %a /opt/siem-agent/siem_agent.py)" = 755 ]'
check "enroll command is installed"       test -x /usr/sbin/siem-agent-enroll
check "dpkg owns the program file"        sh -c 'dpkg -S /opt/siem-agent/siem_agent.py | grep -q siem-agent'
check "no identity or token was created by the package"  sh -c '! [ -e /var/lib/siem-agent/identity.json ]'
expect_fail "no service is running before enrollment" svc_running
check "package verifies (md5sums)"        dpkg --verify siem-agent
check "agent reports its version"         sh -c 'python3 /opt/siem-agent/siem_agent.py --version | grep -q "siem-agent 1\."'

echo "== enrollment failures leave nothing running"
OUT=$(SIEM_ENROLL_TOKEN=enr_wrong siem-agent-enroll --server https://localhost:8482 --ca /w/ca.pem 2>&1); RC=$?
[ "$RC" = 5 ] && ok "a wrong token fails with exit 5" || { bad "wrong token exit $RC"; echo "$OUT" | tail -5; }
echo "$OUT" | grep -q "enrollment failed" && ok "the error says enrollment failed" || bad "error text"
check "no identity after a failed enrollment" sh -c '! [ -e /var/lib/siem-agent/identity.json ]'
OUT=$(SIEM_ENROLL_TOKEN=enr_good siem-agent-enroll --server https://localhost:8482 --ca /w/other.pem 2>&1); RC=$?
[ "$RC" != 0 ] && ok "a CA that does not match the server is refused (exit $RC)" || bad "wrong CA accepted"
check "no identity after the wrong-CA attempt" sh -c '! [ -e /var/lib/siem-agent/identity.json ]'
OUT=$(SIEM_ENROLL_TOKEN=enr_good siem-agent-enroll --server http://localhost:8482 --ca /w/ca.pem 2>&1); RC=$?
[ "$RC" != 0 ] && echo "$OUT" | grep -q "https" && ok "plain http is refused" || bad "http accepted"
OUT=$(SIEM_ENROLL_TOKEN=enr_good siem-agent-enroll --server https://localhost:8482 --ca /w/ca.key 2>&1); RC=$?
[ "$RC" != 0 ] && ok "a file holding a private key is refused as CA" || bad "private key accepted as CA"

echo "== enroll"
OUT=$(SIEM_ENROLL_TOKEN=enr_good siem-agent-enroll --server https://localhost:8482 --ca /w/ca.pem 2>&1); RC=$?
[ "$RC" = 0 ] && ok "enrollment succeeds and the health check passes" || { bad "enroll exit $RC"; echo "$OUT"; }
echo "$OUT" | grep -q "credential accepted" && ok "the installer proved the server accepts the credential" || bad "no proof line"
check "identity file exists, mode 600"    sh -c '[ "$(stat -c %a /var/lib/siem-agent/identity.json)" = 600 ]'
check "state dir is private (700)"        sh -c '[ "$(stat -c %a /var/lib/siem-agent)" = 700 ]'
check "token is not in the config or identity" sh -c '! grep -rq enr_good /etc/siem-agent /var/lib/siem-agent'
check "the token is not in the process list"   sh -c '! ps -ef | grep -v fake_ingest | grep -q enr_goo[d]'
check "service is running"                svc_running
AID1=$(sed -n 's/.*"agent_id": *"\([^"]*\)".*/\1/p' /var/lib/siem-agent/identity.json)
sed -i 's/"heartbeat_interval_s": 60/"heartbeat_interval_s": 3/' /etc/siem-agent/config.json
svc_restart >/dev/null 2>&1
wait_for "grep -Eq '\"family\": *\"heartbeat\"' /w/events.jsonl" 40 && ok "heartbeats arrive at the server" || bad "no heartbeat arrived"
check "events carry the enrolled agent id" grep -q "$AID1" /w/events.jsonl
check "agent --status is healthy"         $PY /opt/siem-agent/siem_agent.py --config /etc/siem-agent/config.json --status
check "a second enroll over an enrolled host keeps the identity" sh -c "SIEM_ENROLL_TOKEN=enr_second siem-agent-enroll >/dev/null 2>&1; grep -q $AID1 /var/lib/siem-agent/identity.json"

echo "== outage and recovery: events written while the server is down arrive afterwards, once"
pkill -f fake_ingest.py; sleep 1
wait_for "$PY /opt/siem-agent/siem_agent.py --config /etc/siem-agent/config.json --status 2>&1 | grep -q 'cannot reach'" 20 && ok "--status reports the server as unreachable" || bad "status did not report the outage"
sleep 8
check "batches wait in the spool during the outage" sh -c 'ls /var/lib/siem-agent/spool/*.json >/dev/null 2>&1'
N0=$(wc -l < /w/events.jsonl)
python3 /t/fake_ingest.py --cert srv.pem --key srv.key --port 8482 --token enr_third --events-log /w/events.jsonl --state-file /w/agents.json >/w/srv2.log 2>&1 &
wait_for "[ \$(wc -l < /w/events.jsonl) -gt $N0 ] && ! ls /var/lib/siem-agent/spool/*.json >/dev/null 2>&1" 90 && ok "the spool drains after the server returns" || bad "spool did not drain"
check "no event id was delivered twice"   sh -c "[ \"\$(grep -o '\"event_id\": *\"[^\"]*\"' /w/events.jsonl | sort | uniq -d | wc -l)\" = 0 ]"

echo "== upgrade over an enrolled host (same package re-applied): identity, config and spool kept, no token"
cp /etc/siem-agent/config.json /w/config.before
dpkg -i "$DEB" >/tmp/dpkg2.log 2>&1 && ok "dpkg -i over an installed package succeeds" || { bad "dpkg -i"; tail -5 /tmp/dpkg2.log; }
check "same agent id after the upgrade"   grep -q "$AID1" /var/lib/siem-agent/identity.json
check "configuration untouched"           cmp /etc/siem-agent/config.json /w/config.before
check "service running after the upgrade" svc_running

echo "== remove keeps identity; reinstall continues as the same agent; purge deletes everything"
dpkg -r siem-agent >/tmp/dpkg3.log 2>&1 && ok "dpkg -r succeeds" || { bad "dpkg -r"; tail -5 /tmp/dpkg3.log; }
gone() { ! svc_registered && ! pgrep -f '[s]iem_agent.py --config'; }
check "service stopped and unregistered"  gone
check "program removed"                   sh -c '! [ -e /opt/siem-agent ]'
check "config and identity kept"          sh -c '[ -f /etc/siem-agent/config.json ] && [ -f /var/lib/siem-agent/identity.json ]'
dpkg -i "$DEB" >/tmp/dpkg4.log 2>&1 && ok "reinstall succeeds without a token" || { bad "reinstall"; tail -5 /tmp/dpkg4.log; }
check "reinstall is the same agent"       grep -q "$AID1" /var/lib/siem-agent/identity.json
check "service runs again"                svc_running
dpkg -P siem-agent >/tmp/dpkg5.log 2>&1 && ok "dpkg --purge succeeds" || { bad "dpkg -P"; tail -5 /tmp/dpkg5.log; }
check "purge removed config, state and program" sh -c '! [ -e /etc/siem-agent ] && ! [ -e /var/lib/siem-agent ] && ! [ -e /opt/siem-agent ]'
check "nothing is left running"           sh -c "! pgrep -f '[s]iem_agent.py --config'"

purged() { ! [ -e /etc/siem-agent ] && ! [ -e /var/lib/siem-agent ] && ! [ -e /opt/siem-agent ] && ! svc_registered; }
echo "== the tar.gz installer on the same host"
mkdir -p /w/tar && tar xzf "$(dirname "$DEB")"/siem-agent-*-linux.tar.gz -C /w/tar
D=$(ls -d /w/tar/siem-agent-*)
expect_fail "a missing token is refused (no terminal)" sh "$D/install.sh" --server https://localhost:8482 --ca /w/ca.pem
OUT=$(SIEM_ENROLL_TOKEN=enr_third sh "$D/install.sh" --server https://localhost:8482 --ca /w/ca.pem 2>&1); RC=$?
[ "$RC" = 0 ] && ok "install.sh from the tar.gz enrolls and verifies" || { bad "tar install exit $RC"; echo "$OUT" | tail -8; }
sh "$D/uninstall.sh" >/dev/null 2>&1; check "uninstall keeps the identity" test -f /var/lib/siem-agent/identity.json
sh "$D/uninstall.sh" --purge >/dev/null 2>&1; check "uninstall --purge removes everything" purged

echo "== systemd unit syntax (systemd-analyze, no running systemd needed)"
if apt-get install -y -qq systemd >/dev/null 2>&1 && command -v systemd-analyze >/dev/null 2>&1; then
  sed -e 's|^SupplementaryGroups=.*|SupplementaryGroups=adm|' -e 's|/usr/bin/python3|/usr/bin/python3|' "$D/siem-agent.service" > /w/siem-agent.service
  mkdir -p /opt/siem-agent && cp "$D/siem_agent.py" /opt/siem-agent/ && useradd -r -M siem-agent 2>/dev/null
  OUT=$(systemd-analyze verify /w/siem-agent.service 2>&1); echo "$OUT" | grep -qi "unknown\|error\|invalid" && { bad "systemd-analyze verify"; echo "$OUT"; } || ok "systemd-analyze verify reports no problems with the unit"
else
  echo "  skip systemd-analyze (could not install systemd in the container)"
fi
echo "== $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
