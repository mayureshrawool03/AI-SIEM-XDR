#!/usr/bin/env bash
# Creates the Secrets in namespace "kavach": siem-secrets (all passwords/tokens) and ingest-tls (CA + server cert for agents).
# Idempotent: existing secrets are NOT overwritten.
# ClickHouse is EXTERNAL and its four service users (siem_writer, siem_processor, siem_api, siem_ai) already exist with fixed passwords, so
# this script does NOT invent them: pass the SAME values used when those users were created, e.g. from your local .env without printing it:
#   set -a; . ./.env; set +a; INGEST_HOSTNAME=agents.siem.example.com k8s/scripts/gen-secrets.sh
# Usage: INGEST_HOSTNAME=agents.siem.example.com ./gen-secrets.sh        (use `--context`-safe: honours $KUBECTL_CONTEXT)
# The ingest cert here is signed by a throw-away CA created in a temp dir. For production use your own CA / cert-manager and
# create the ingest-tls secret (keys: ca.pem, ingest.pem, ingest.key) yourself before running this script; it will be kept.
set -euo pipefail
NS="${NAMESPACE:-kavach}"
K="kubectl ${KUBECTL_CONTEXT:+--context $KUBECTL_CONTEXT}"
HOST="${INGEST_HOSTNAME:?set INGEST_HOSTNAME to the public DNS name agents will connect to}"
rand() { openssl rand -base64 36 | tr -d '/+=\n' | cut -c1-40; }
miss=""; for v in CH_WRITER_PASSWORD CH_PROCESSOR_PASSWORD CH_API_PASSWORD CH_AI_PASSWORD; do [ -n "${!v:-}" ] || miss="$miss $v"; done
if ! $K -n "$NS" get secret siem-secrets >/dev/null 2>&1 && [ -n "$miss" ]; then
  echo "missing:$miss. They must equal the passwords of the siem_* users on the external ClickHouse (random values would not match)."; exit 1
fi

$K get ns "$NS" >/dev/null 2>&1 || $K create ns "$NS"

if $K -n "$NS" get secret siem-secrets >/dev/null 2>&1; then
  echo "siem-secrets exists: left unchanged"
else
  $K -n "$NS" create secret generic siem-secrets \
    --from-literal=ADMIN_PASSWORD="$(rand)" --from-literal=ANALYST_PASSWORD="$(rand)" --from-literal=VIEWER_PASSWORD="$(rand)" \
    --from-literal=JWT_SECRET="$(rand)$(rand)" \
    --from-literal=CH_WRITER_PASSWORD="$CH_WRITER_PASSWORD" --from-literal=CH_PROCESSOR_PASSWORD="$CH_PROCESSOR_PASSWORD" \
    --from-literal=CH_API_PASSWORD="$CH_API_PASSWORD" --from-literal=CH_AI_PASSWORD="$CH_AI_PASSWORD" \
    --from-literal=INGEST_ADMIN_TOKEN="$(rand)" --from-literal=AI_SERVICE_TOKEN="$(rand)" >/dev/null
  echo "created siem-secrets (read console logins with: kubectl -n $NS get secret siem-secrets -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d)"
fi

if $K -n "$NS" get secret ingest-tls >/dev/null 2>&1; then
  echo "ingest-tls exists: left unchanged"
else
  T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT; cd "$T"
  openssl genrsa -out ca.key 4096 2>/dev/null
  openssl req -x509 -new -nodes -key ca.key -sha256 -days 825 -subj "/CN=SIEM CA" -out ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash"
  openssl genrsa -out ingest.key 2048 2>/dev/null
  printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=%s\n' "$HOST" > req.cnf
  printf 'subjectAltName=DNS:%s,DNS:ingest,DNS:ingest.%s.svc,DNS:ingest.%s.svc.cluster.local\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "$HOST" "$NS" "$NS" > ext.cnf
  openssl req -new -key ingest.key -out ingest.csr -config req.cnf
  openssl x509 -req -in ingest.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out ingest.pem -days 365 -sha256 -extfile ext.cnf 2>/dev/null
  $K -n "$NS" create secret generic ingest-tls --from-file=ca.pem --from-file=ingest.pem --from-file=ingest.key >/dev/null
  echo "created ingest-tls for $HOST. Give agents/collectors the CA with:"
  echo "  kubectl -n $NS get secret ingest-tls -o jsonpath='{.data.ca\\.pem}' | base64 -d > ca.pem"
  echo "(the CA private key was discarded; re-issue by deleting the secret and re-running this script)"
fi
