#!/usr/bin/env bash
# LEGACY (Compose-era, generic base images): builds siemxdr-py/-api/-ui. The Kubernetes deployment in k8s/kavach uses kavach-backend/-ai/-api/-frontend, built from
# backend/Dockerfile, backend/Dockerfile.ai, backend/Dockerfile.api and frontend/Dockerfile.git (see k8s/kavach/README.md). Do not use this script for k8s/kavach.
# Builds the three images from the repo root and pushes them. Tag = content hash of the sources (git may be unavailable).
# Usage: REGISTRY=registry.example.com/team PLATFORM=linux/amd64 ./build-push.sh     (PLATFORM must match the cluster nodes' CPU)
# Prints the TAG; pass it to deploy.sh.
set -euo pipefail
cd "$(dirname "$0")/../.."
REGISTRY="${REGISTRY:?set REGISTRY, e.g. registry.example.com/team}"
PLATFORM="${PLATFORM:?set PLATFORM: linux/amd64 or linux/arm64}"
TAG="${TAG:-$(find backend frontend -type f ! -name '*.pyc' ! -path '*/node_modules/*' -print0 | sort -z | xargs -0 shasum | shasum | cut -c1-12)}"
docker buildx build --platform "$PLATFORM" -f backend/services/Dockerfile -t "$REGISTRY/siemxdr-py:$TAG"  --push .
docker buildx build --platform "$PLATFORM" -f backend/api/Dockerfile      -t "$REGISTRY/siemxdr-api:$TAG" --push .
docker buildx build --platform "$PLATFORM" -f frontend/Dockerfile         -t "$REGISTRY/siemxdr-ui:$TAG"  --push .
echo "TAG=$TAG"
