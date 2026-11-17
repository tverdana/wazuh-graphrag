#!/usr/bin/env bash
# Local Ollama models of the final project (Ollama at $OLLAMA_HOST, default 127.0.0.1:11434).
#
#   models/create.sh   pull qwen3.5:9b + qwen3-embedding:0.6b if missing, then
#                      create wg-qwen9b from Modelfile.qwen9b (num_ctx 8192, temperature 0)
set -euo pipefail

MODELS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_MODELS=(qwen3.5:9b qwen3-embedding:0.6b)
LOCAL_MODEL="wg-qwen9b"

log() { printf '\033[1;32m[models]\033[0m %s\n' "$*"; }

command -v ollama >/dev/null || { echo "ollama is not installed" >&2; exit 1; }
ollama list >/dev/null 2>&1 || { echo "ollama is not running (ollama serve)" >&2; exit 1; }

for model in "${BASE_MODELS[@]}"; do
  if ollama show "$model" >/dev/null 2>&1; then
    log "$model present"
  else
    log "pulling $model"
    ollama pull "$model"
  fi
done

log "creating $LOCAL_MODEL from Modelfile.qwen9b"
ollama create "$LOCAL_MODEL" -f "$MODELS_DIR/Modelfile.qwen9b"
ollama show "$LOCAL_MODEL" --parameters
