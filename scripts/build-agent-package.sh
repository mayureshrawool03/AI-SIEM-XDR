#!/bin/sh
# Builds an agent deployment package (docs/agent-deployment.md). Run on a trusted build host, then sign the result with scripts/sign-agent-manifest.cjs.
#   scripts/build-agent-package.sh --version 1.2.0 --platform linux|macos|windows --ca /path/to/server-ca.pem [--out dist]
# The package holds the agent, its installer and deploy script, the configuration profiles and the server's CA CERTIFICATE (public). No secret is ever put in a package.
set -eu
VERSION=""; PLATFORM=""; CA=""; OUT="dist"
while [ $# -gt 0 ]; do case $1 in --version) VERSION=$2; shift 2;; --platform) PLATFORM=$2; shift 2;; --ca) CA=$2; shift 2;; --out) OUT=$2; shift 2;; *) echo "unknown option: $1"; exit 2;; esac; done
case "$VERSION" in ""|*[!0-9A-Za-z._+-]*) echo "--version must be letters, digits and . _ + -"; exit 2;; esac
[ -f "$CA" ] || { echo "--ca must be the server's CA certificate (public) file"; exit 2; }
grep -q "BEGIN CERTIFICATE" "$CA" || { echo "$CA is not a PEM certificate"; exit 2; }
if grep -qE "PRIVATE KEY" "$CA"; then echo "REFUSING: $CA contains a private key. Package only the public certificate."; exit 2; fi
HERE=$(cd "$(dirname "$0")/.." && pwd)
case "$PLATFORM" in linux) FMT=linux-tar;; macos) FMT=macos-tar;; windows) FMT=windows-zip;; *) echo "--platform must be linux, macos or windows"; exit 2;; esac
# the archives (and the native .deb / .pkg) come from one builder, so this signed-package flow and scripts/build_agent_packages.py cannot drift apart. It also refuses a --version that differs from siem_agent.py.
python3 "$HERE/scripts/build_agent_packages.py" --version "$VERSION" --ca "$CA" --out "$OUT" --formats "$FMT" || exit $?
EXT=tar.gz; [ "$PLATFORM" = windows ] && EXT=zip
FILE="siem-agent-$VERSION-$PLATFORM.$EXT"; DEST="$(cd "$OUT" && pwd)/agent-$VERSION/$FILE"
SUM=$( (sha256sum "$DEST" 2>/dev/null || shasum -a 256 "$DEST") | cut -d' ' -f1); SIZE=$(wc -c < "$DEST" | tr -d ' ')
echo "sha256 $SUM"; echo "size   $SIZE"
echo "next: node scripts/sign-agent-manifest.cjs --key <private-key.pem> --package $DEST --version $VERSION --platform $PLATFORM --arch <arch,...> --url https://<package-host>/<path>/$FILE --channel stable"
