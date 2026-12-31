#!/usr/bin/env bash
# Local-development CA + ingest server certificate (SAN: ingest, localhost, 127.0.0.1). NOT for production.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p certs; cd certs
if [ -f ingest.pem ]; then echo "certs already exist"; exit 0; fi
openssl genrsa -out ca.key 4096 2>/dev/null
openssl req -x509 -new -nodes -key ca.key -sha256 -days 825 -subj "/CN=SIEM Local Dev CA" -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash"
openssl genrsa -out ingest.key 2048 2>/dev/null
cat > req.cnf <<CNF
[req]
distinguished_name=dn
prompt=no
[dn]
CN=ingest
CNF
cat > ext.cnf <<CNF
subjectAltName=DNS:ingest,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
basicConstraints=CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
CNF
openssl req -new -key ingest.key -out ingest.csr -config req.cnf
openssl x509 -req -in ingest.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out ingest.pem -days 365 -sha256 -extfile ext.cnf 2>/dev/null
rm -f ingest.csr req.cnf ext.cnf ca.srl
chmod 600 ca.key; chmod 644 ca.pem ingest.pem ingest.key   # container user must read the key (dev only)
echo "Generated certs/ (CA valid 825d, server cert 365d). Private CA key stays in certs/ca.key - keep it off shared hosts."
