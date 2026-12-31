#!/bin/sh
# Jamf Pro (or any macOS MDM that runs scripts as root): enrolls this Mac with a limited group token. Safe to run again: an enrolled Mac is left as it is.
#
#   1. Deploy the enrollment kit folder to the Mac first (a package that places siem-enroll-kit in /private/var/tmp).
#   2. Make a token for this rollout:  scripts/rollout.py ... token --devices N --hours H   (or in the console).
#   3. Jamf policy > Scripts: Parameter 4 = the token. Parameter 5 (optional) = the kit folder.
#
# Who can see the token: Jamf administrators who can read the policy, and, for the moments the script runs, local users listing processes (Jamf passes parameters as arguments).
# That is why the token must be limited to the number of Macs in the rollout, be short-lived, and be cancelled afterwards.
set -eu
TOKEN=${4:-${SIEM_ENROLL_TOKEN:-}}
KIT=${5:-/private/var/tmp/siem-enroll-kit}

[ "$(id -u)" = 0 ] || { echo "ERROR: run as root (Jamf does this)." >&2; exit 1; }
for p in /etc/siem-agent /var/lib/siem-agent /opt/siem-agent /Library/LaunchDaemons/com.siem.agent.plist; do
  if [ -e "$p" ]; then echo "An agent is already installed ($p). Nothing to do."; exit 0; fi
done
[ -n "$TOKEN" ] || { echo "ERROR: no token. Set script parameter 4 in the Jamf policy." >&2; exit 1; }
[ -f "$KIT/enroll.sh" ] || { echo "ERROR: enrollment kit not found at $KIT. Deploy it before this script." >&2; exit 1; }
# the kit is run as root: refuse a folder that an ordinary user could have changed
OWNER=$(stat -f %u "$KIT" 2>/dev/null || stat -c %u "$KIT")
[ "$OWNER" = 0 ] || { echo "ERROR: $KIT is not owned by root, so it will not be run." >&2; exit 1; }
if [ -n "$(find "$KIT" \( -perm -020 -o -perm -002 -o ! -user 0 \) -print | head -n 1)" ]; then echo "ERROR: $KIT contains files that others can change, so it will not be run." >&2; exit 1; fi

SIEM_ENROLL_TOKEN="$TOKEN"
export SIEM_ENROLL_TOKEN
unset TOKEN
RC=0
sh "$KIT/enroll.sh" || RC=$?
unset SIEM_ENROLL_TOKEN
exit "$RC"
