#!/usr/bin/env bash
# Creates .env from .env.example with freshly generated random secrets. Never overwrites existing values:
# on an existing .env it only APPENDS keys that .env.example has and .env lacks (new secrets get generated), so upgrades are safe.
set -euo pipefail
cd "$(dirname "$0")/.."
rnd() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
SHORT="ADMIN_PASSWORD ANALYST_PASSWORD VIEWER_PASSWORD CH_ADMIN_PASSWORD CH_WRITER_PASSWORD CH_PROCESSOR_PASSWORD CH_API_PASSWORD CH_AI_PASSWORD CH_FEEDS_PASSWORD CH_SIGNER_PASSWORD"
LONG="JWT_SECRET INGEST_ADMIN_TOKEN AI_SERVICE_TOKEN SIGNER_TOKEN INGEST_SIGNER_TOKEN"
if [ -f .env ]; then
  added=0
  while IFS= read -r line; do
    case "$line" in ''|\#*) continue;; esac
    k="${line%%=*}"
    grep -q "^$k=" .env && continue
    v="${line#*=}"
    case " $SHORT " in *" $k "*) [ "${v#GENERATE}" != "$v" ] && v="$(rnd 20)";; esac
    case " $LONG " in *" $k "*) [ "${v#GENERATE}" != "$v" ] && v="$(rnd 48)";; esac
    echo "$k=$v" >> .env; added=$((added+1)); echo "added missing setting: $k"
  done < .env.example
  echo ".env already exists - kept ($added new setting(s) appended)"; exit 0
fi
cp .env.example .env
for k in $SHORT; do sed -i.bak "s|^$k=GENERATE.*|$k=$(rnd 20)|" .env; done
for k in $LONG; do sed -i.bak "s|^$k=GENERATE.*|$k=$(rnd 48)|" .env; done
rm -f .env.bak; chmod 600 .env
echo "Created .env with generated secrets (mode 600). Console logins: admin / analyst / viewer - passwords are in .env"
