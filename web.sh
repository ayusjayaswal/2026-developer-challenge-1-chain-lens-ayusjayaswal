#!/usr/bin/env bash
set -euo pipefail
###############################################################################
# web.sh — Chain Lens Bitcoin transaction web visualizer
#
# Starts the web visualizer server.
#
# Behavior:
#   - Reads PORT env var (default: 3000)
#   - Prints the URL (e.g., http://127.0.0.1:3000) to stdout
#   - Keeps running until terminated (CTRL+C / SIGTERM)
#   - Serves GET /api/health -> 200 { "ok": true }
###############################################################################
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-3000}"

echo "http://127.0.0.1:$PORT"

exec uvicorn src.web.main:app \
  --host 127.0.0.1 \
  --port "$PORT" \
  --reload \
  --app-dir "$SCRIPT_DIR"
