#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${1:-${PORT:-${STREAMLIT_PORT:-8504}}}"
HOST="${APP_HOST:-0.0.0.0}"

cd "$ROOT_DIR"

echo "[aegisai] Cleaning Python and Streamlit caches"
find . -type d -name "__pycache__" -prune -exec rm -rf {} +
find . -type d -name ".pytest_cache" -prune -exec rm -rf {} +
rm -rf .streamlit-cache .cache ~/.streamlit/cache 2>/dev/null || true
mkdir -p outputs .cache

if command -v lsof >/dev/null 2>&1; then
  PORT_PIDS="$(lsof -ti tcp:${PORT} || true)"
  if [ -n "$PORT_PIDS" ]; then
    echo "[aegisai] Closing processes on port ${PORT}"
    echo "$PORT_PIDS" | xargs kill -9 || true
  fi
fi

export STREAMLIT_PORT="$PORT"

STREAMLIT_BIN="streamlit"
if [ -x "${ROOT_DIR}/venv/bin/streamlit" ]; then
  STREAMLIT_BIN="${ROOT_DIR}/venv/bin/streamlit"
elif [ -x "${ROOT_DIR}/.venv/bin/streamlit" ]; then
  STREAMLIT_BIN="${ROOT_DIR}/.venv/bin/streamlit"
fi

echo "[aegisai] Starting Streamlit on ${HOST}:${PORT}"
exec "$STREAMLIT_BIN" run ui.py --server.address "$HOST" --server.port "$PORT" --server.headless true
