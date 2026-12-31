#!/bin/sh
# Host-side deployment script for Linux and macOS (docs/agent-deployment.md). It runs ON THE HOST, from the package the console's command downloaded and verified (SHA-256), as root:
#
#   sudo ./deploy.sh --server https://siem.example.internal:8482 --deployment dp-0123456789ab --mode check|install|cleanup --profile default \
#                    [--expect-platform linux --expect-arch x86_64]
#
#   check    prerequisite check only: READS the host, installs nothing, changes nothing
#   install  preflight, then the platform installer, then the configuration profile, then reports; the console declares success only when the agent has checked in
#   cleanup  removes what a failed or cancelled install left behind (uninstall --purge)
#
# The deployment token is asked for with the input hidden (or read from SIEM_ENROLL_TOKEN): it is never a command-line argument, so it is not in shell history or `ps`.
# The script never downloads anything, never runs anything it was not shipped with, and stops (and reports) at the first failure.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SERVER=""; DEP=""; MODE="install"; PROFILE="default"; PY=""; EXP_PLAT=""; EXP_ARCH=""
while [ $# -gt 0 ]; do case $1 in
  --server) SERVER=$2; shift 2;; --deployment) DEP=$2; shift 2;; --mode) MODE=$2; shift 2;; --profile) PROFILE=$2; shift 2;; --python) PY=$2; shift 2;;
  --expect-platform) EXP_PLAT=$2; shift 2;; --expect-arch) EXP_ARCH=$2; shift 2;; *) echo "unknown option: $1"; exit 2;; esac; done
case "$SERVER" in https://*) ;; *) echo "--server must be an https:// URL (the agent never uses plain HTTP)"; exit 2;; esac
case "$DEP" in dp-????????????) ;; *) echo "--deployment must look like dp-0123456789ab"; exit 2;; esac
case "$MODE" in check|install|cleanup) ;; *) echo "--mode must be check, install or cleanup"; exit 2;; esac
case "$PROFILE" in *[!a-z0-9_-]*|"") echo "invalid --profile"; exit 2;; esac
OS=$(uname -s); case "$OS" in Linux) PLAT=linux;; Darwin) PLAT=macos;; *) echo "unsupported operating system: $OS"; exit 2;; esac
[ -z "$EXP_PLAT" ] && EXP_PLAT=$PLAT
ARCH=$(uname -m)
if [ "$MODE" != check ] && [ "$(id -u)" != 0 ]; then echo "run with sudo: $MODE needs root"; exit 2; fi

# the token: hidden prompt, never an argument
TOKEN=${SIEM_ENROLL_TOKEN:-}
if [ -z "$TOKEN" ]; then
  if [ ! -r /dev/tty ]; then echo "no terminal to ask for the token: set SIEM_ENROLL_TOKEN for this one command"; [ "$MODE" = cleanup ] || exit 2; fi
  if [ -r /dev/tty ]; then
    printf "Deployment token (input hidden%s): " "$([ "$MODE" = cleanup ] && echo ', press Enter to skip reporting')" > /dev/tty
    stty -echo < /dev/tty 2>/dev/null || true; read -r TOKEN < /dev/tty || TOKEN=""; stty echo < /dev/tty 2>/dev/null || true; printf "\n" > /dev/tty
  fi
fi
[ -n "$TOKEN" ] || [ "$MODE" = cleanup ] || { echo "a deployment token is required"; exit 2; }
export SIEM_ENROLL_TOKEN="$TOKEN" SIEM_SERVER_URL="$SERVER" SIEM_CA_FILE="$HERE/ca.pem"
unset TOKEN

# macOS: prefer the root-owned Command Line Tools Python (see install-macos.sh)
if [ -z "$PY" ] && [ "$PLAT" = macos ] && xcode-select -p >/dev/null 2>&1 && (cd / && /usr/bin/python3 -c 'import sys, ssl; sys.exit(0 if sys.version_info >= (3, 8) else 1)') >/dev/null 2>&1; then PY=/usr/bin/python3; fi
if [ -z "$PY" ]; then PY=$(command -v python3 || command -v python2.7 || command -v python || true); fi
[ -n "$PY" ] || { echo "python not found: install Python 3.8+ first"; exit 3; }
AGENT="$HERE/siem_agent.py"
report() { [ -n "${SIEM_ENROLL_TOKEN:-}" ] || return 0; "$PY" "$AGENT" --deploy-report "$1" ${2:+--code "$2"} ${3:+--detail "$3"} >/dev/null 2>&1 || true; }
# an unexpected failure is reported once and never leaves the console waiting
FAILED_REPORTED=0
trap 'rc=$?; if [ "$rc" != 0 ] && [ "$FAILED_REPORTED" = 0 ] && [ "$MODE" = install ]; then report failed install_failed "the deployment script stopped unexpectedly (exit $rc)"; fi' EXIT
fail() { FAILED_REPORTED=1; echo "FAILED: $2"; report failed "$1" "$2"; exit "${3:-1}"; }

if [ "$MODE" = cleanup ]; then
  echo "Removing what the installer put on this host (uninstall --purge)..."
  UN="$HERE/uninstall.sh"; [ "$PLAT" = macos ] && UN="$HERE/uninstall-macos.sh"
  sh "$UN" --purge || echo "(nothing to remove, or removal reported a problem: see above)"
  report cleanup_done "" "cleanup run on the host"
  echo "Cleanup finished. Revoke any enrolled agent in the console (Administration > Agents) if it still shows as active."
  exit 0
fi

echo "Prerequisite check ($MODE) - nothing is changed on this host:"
set +e
"$PY" "$AGENT" --preflight --mode "$MODE" --expect-platform "$EXP_PLAT" --expect-arch "${EXP_ARCH:-$ARCH}"
RC=$?
set -e
if [ "$RC" != 0 ]; then FAILED_REPORTED=1; echo "Prerequisites not met (reported to the console). Fix the items marked FAIL and retry."; exit 3; fi
[ "$MODE" = check ] && { echo "All prerequisites are met. Nothing was installed."; exit 0; }

# package integrity was verified by the download command (SHA-256) before this script could run; say so rather than implying a second check
report package_verified "" "package checksum verified by the download command"
report installing "" "running the platform installer"
if [ "$PLAT" = macos ]; then INST="$HERE/install-macos.sh"; else INST="$HERE/install.sh"; fi
echo "Installing (the installer reads the token from the environment)..."
sh "$INST" --server "$SERVER" --ca "$HERE/ca.pem" --python "$PY" || fail install_failed "the platform installer failed: see the output above (nothing else was changed)"

PROF="$HERE/profiles/$PROFILE.json"
if [ -f "$PROF" ] && [ "$PROFILE" != default ]; then
  "$PY" "$AGENT" --config /etc/siem-agent/config.json --apply-profile "$PROF" || fail install_failed "the configuration profile was refused or could not be applied"
fi
# an upgrade replaces the file of an agent that is ALREADY running: restart it so the new code and profile are what actually runs
if [ "$PLAT" = macos ]; then launchctl kickstart -k system/com.siem.agent >/dev/null 2>&1 || true; else systemctl restart siem-agent >/dev/null 2>&1 || /etc/init.d/siem-agent restart >/dev/null 2>&1 || true; fi
report installed "" "installer finished; waiting for the agent to check in"
echo "Installed. The console marks this deployment successful only after the agent checks in with its version and health (usually within a minute)."
