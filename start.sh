#!/usr/bin/env bash
set -euo pipefail

export OLLAMA_HOST="${OLLAMA_HOST:-127.0.0.1:11434}"
MODEL="${OLLAMA_MODEL:-qwen3:0.6b}"

printf '[Galaxy Flash] Starting local Ollama runtime...\n'
ollama serve >/tmp/ollama.log 2>&1 &
OLLAMA_PID=$!

cleanup() {
  kill "$OLLAMA_PID" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

ready=0

for attempt in $(seq 1 90); do
  if curl -fsS "http://${OLLAMA_HOST}/api/tags" >/dev/null 2>&1; then
    ready=1
    break
  fi

  if ! kill -0 "$OLLAMA_PID" 2>/dev/null; then
    cat /tmp/ollama.log || true
    echo '[Galaxy Flash] Ollama stopped unexpectedly.' >&2
    exit 1
  fi

  sleep 2
done

if [ "$ready" -ne 1 ]; then
  cat /tmp/ollama.log || true
  echo '[Galaxy Flash] Ollama did not become ready in time.' >&2
  exit 1
fi

printf '[Galaxy Flash] Preparing model %s (first startup may take several minutes)...\n' "$MODEL"
ollama pull "$MODEL"

printf '[Galaxy Flash] Starting Galaxy API...\n'
node src/server.js
