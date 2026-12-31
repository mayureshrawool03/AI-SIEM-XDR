#!/usr/bin/env bash
# FINAL cutover step only: moves the Wazuh RULE files out of the active ruleset into an archive (nothing is deleted), or moves them back.
# It never touches decoders/. Do this ONLY after the shadow-mode evaluation has been reviewed (docs/ai-detection.md) and the switches below are already set.
#
#   scripts/wazuh-rules-cutover.sh status                      show what is active and what is archived
#   scripts/wazuh-rules-cutover.sh archive                     dry run: shows what WOULD move
#   scripts/wazuh-rules-cutover.sh archive --yes               moves rules/ to backend/ruleset/archive/wazuh-4.14-rules-<date>/
#   scripts/wazuh-rules-cutover.sh restore [--yes]             moves the most recent archive back to rules/
#
# Archiving is not what turns the rules off: the switch is WAZUH_RULES_ENABLED=false + AI_ONLY_ACKNOWLEDGED=true + AI_DETECT_MODE=alerts. Archive after that, then rebuild the images
# (the ruleset is baked into the python image and mounted into the API). Rollback: restore, set WAZUH_RULES_ENABLED=true, rebuild/redeploy.
set -euo pipefail
cd "$(dirname "$0")/.."
BASE="${RULESET_DIR:-backend/ruleset}"            # RULESET_DIR is only for testing the script on a copy
ACTIVE="$BASE/wazuh-4.14/rules"; ARCH="$BASE/archive"
cmd="${1:-status}"; yes=0; [ "${2:-}" = "--yes" ] && yes=1
count() { find "$1" -maxdepth 1 -name '*.xml' 2>/dev/null | wc -l | tr -d ' '; }
latest() { ls -d "$ARCH"/wazuh-4.14-rules-* 2>/dev/null | sort | tail -1; }

case "$cmd" in
  status)
    echo "active rules : $ACTIVE ($(count "$ACTIVE") files)"; echo "decoders     : $BASE/wazuh-4.14/decoders ($(count "$BASE/wazuh-4.14/decoders") files, never moved)"
    echo "archives     : $(ls -d "$ARCH"/wazuh-4.14-rules-* 2>/dev/null | tr '\n' ' ' || true)" ;;
  archive)
    [ -d "$ACTIVE" ] || { echo "nothing to archive: $ACTIVE does not exist"; exit 1; }
    dest="$ARCH/wazuh-4.14-rules-$(date +%Y%m%d-%H%M%S)"
    echo "would move $(count "$ACTIVE") rule files: $ACTIVE -> $dest"
    if [ $yes = 1 ]; then mkdir -p "$ARCH"; mv "$ACTIVE" "$dest"; echo "archived. decoders untouched. Rebuild images, then verify the processor logs 'rules OFF' and the AI detector is in alerts mode."
    else echo "dry run. Re-run with --yes only after the evaluation is reviewed and WAZUH_RULES_ENABLED=false, AI_ONLY_ACKNOWLEDGED=true, AI_DETECT_MODE=alerts are set."; fi ;;
  restore)
    src="$(latest)"; [ -n "$src" ] || { echo "no archive found in $ARCH"; exit 1; }
    [ ! -e "$ACTIVE" ] || { echo "refusing: $ACTIVE already exists"; exit 1; }
    echo "would move $(count "$src") rule files: $src -> $ACTIVE"
    if [ $yes = 1 ]; then mv "$src" "$ACTIVE"; echo "restored. Set WAZUH_RULES_ENABLED=true and rebuild/redeploy."; else echo "dry run. Re-run with --yes."; fi ;;
  *) echo "usage: $0 status | archive [--yes] | restore [--yes]"; exit 2 ;;
esac
