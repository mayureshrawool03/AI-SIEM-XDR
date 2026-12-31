#!/usr/bin/env bash
# Pull the model configured in .env into Ollama.
#   containerised Ollama:   docker compose --profile ai up -d ollama && ./scripts/pull-model.sh
#   host Ollama (OLLAMA_URL=http://host.docker.internal:11434): uses the host 'ollama' CLI.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
M="${OLLAMA_MODEL:-qwen2.5:3b}"
if [[ "${OLLAMA_URL:-}" == *host.docker.internal* ]]; then ollama pull "$M"; else docker compose --profile ai exec ollama ollama pull "$M"; fi
echo "Model $M ready. Check: AI Analysis page or  curl -s http://127.0.0.1:${UI_PORT:-8480}/api/ai/status (after login)"
