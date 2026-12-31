#!/bin/sh
# Builds the folder you copy to other machines so they can enroll.
#   sh scripts/make-enroll-kit.sh --server https://agents.example.com:8482 --ca /path/server-ca.pem [--server-ip 10.0.0.5] [--out dist]
# --server-ip: for a server name that devices cannot look up. The enrollment script then adds "<ip> <name>" to each device's hosts file.
# Output: <out>/siem-enroll-kit.tar.gz (Linux, macOS) and, if 'zip' is installed, <out>/siem-enroll-kit.zip (Windows).
# The kit holds the agent, its installers, the server address and the PUBLIC CA certificate. It never holds a token or a private key.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd); AG="$HERE/backend/agent"
SERVER=""; CA=""; OUT="$HERE/dist"; SERVER_IP=""
die() { echo "ERROR: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case $1 in
    --server|--server-ip|--ca|--out)
      [ $# -ge 2 ] || die "$1 needs a value"
      case $1 in --server) SERVER=$2;; --server-ip) SERVER_IP=$2;; --ca) CA=$2;; --out) OUT=$2;; esac
      shift 2;;
    *) die "unknown option: $1";;
  esac
done
SERVER=${SERVER%/}
printf '%s\n' "$SERVER" | grep -Eq '^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$' || die "--server must look like https://host:8482"
if [ -n "$SERVER_IP" ]; then
  printf '%s\n' "$SERVER_IP" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$|^[0-9A-Fa-f]*:[0-9A-Fa-f:.]+$' || die "--server-ip must be an IP address"
  case $SERVER_IP in 127.*|0.0.0.0|::1|::) die "--server-ip is a loopback or empty address: other machines cannot reach it";; esac
  printf '%s\n' "$SERVER" | grep -Eq '^https://(\[|([0-9]+\.){3}[0-9]+(:|$))' && die "--server is already an IP address: --server-ip is not needed"
fi
case $SERVER in https://localhost|https://localhost:*|https://127.*|'https://[::1]'*) die "--server is a loopback address: other machines cannot reach it";; esac
[ -f "$CA" ] || die "--ca must be the server's public CA certificate file"
if grep -q "PRIVATE KEY" "$CA"; then die "REFUSING: $CA contains a private key"; fi
[ "$(grep -c 'BEGIN CERTIFICATE' "$CA")" -ge 1 ] || die "$CA is not a PEM certificate"

STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
K="$STAGE/siem-enroll-kit"; mkdir -p "$K"
# an explicit list: nothing else from the repository (certificates, keys, .env) can end up in the kit
for f in siem_agent.py enroll.sh enroll.ps1 install.sh uninstall.sh siem-agent.service siem-agent.initd config.example.json \
         install-macos.sh uninstall-macos.sh config.macos.example.json install-windows.ps1 uninstall-windows.ps1 config.windows.example.json; do
  cp "$AG/$f" "$K/$f"
done
cp "$CA" "$K/ca.pem"
printf 'SERVER_URL=%s\n' "$SERVER" > "$K/server.conf"
if [ -n "$SERVER_IP" ]; then printf 'SERVER_IP=%s\n' "$SERVER_IP" >> "$K/server.conf"; fi
chmod 755 "$K"; chmod 644 "$K"/*

mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
(cd "$STAGE" && COPYFILE_DISABLE=1 tar czf "$OUT/siem-enroll-kit.tar.gz" siem-enroll-kit)
rm -f "$OUT/siem-enroll-kit.zip"
if command -v zip >/dev/null 2>&1; then (cd "$STAGE" && zip -qr "$OUT/siem-enroll-kit.zip" siem-enroll-kit); fi

echo "Server: $SERVER"
if [ -n "$SERVER_IP" ]; then echo "Hosts:  enrollment adds '$SERVER_IP $(printf '%s' "$SERVER" | sed -e 's#^https://##' -e 's#:[0-9]*$##' | tr 'A-Z' 'a-z')' to each device"; fi
if command -v openssl >/dev/null 2>&1; then echo "CA:     $(openssl x509 -in "$CA" -noout -subject -fingerprint -sha256 | tr '\n' ' ')"; fi
for f in "$OUT"/siem-enroll-kit.tar.gz "$OUT"/siem-enroll-kit.zip; do
  if [ -f "$f" ]; then echo "Built:  $f"; echo "  sha256 $( (sha256sum "$f" 2>/dev/null || shasum -a 256 "$f") | cut -d' ' -f1)"; fi
done
