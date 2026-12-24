#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST="${FDW_HOST:-127.0.0.1}"
PORT="${FDW_PORT:-8000}"

VENV_PY="$ROOT_DIR/.venv/bin/python"
if [[ ! -x "$VENV_PY" ]]; then
  echo "[ERROR] Python virtual environment not found at $VENV_PY"
  echo "        Run ./scripts/install_deps.sh first."
  exit 1
fi

# Ensure tools/bin and .venv/bin are on PATH for external extractors & decryptors
export PATH="$ROOT_DIR/.venv/bin:$ROOT_DIR/tools/bin:$PATH"

# Build frontend if dist/ is missing and node/npm are installed
if [[ ! -f "$ROOT_DIR/frontend/dist/index.html" ]]; then
  if command -v npm >/dev/null 2>&1 && [[ -f "$ROOT_DIR/frontend/package.json" ]]; then
    echo "[INFO] Building frontend into frontend/dist/..."
    (cd "$ROOT_DIR/frontend" && npm run build)
  else
    echo "[WARN] frontend/dist/index.html not found; API will still start on http://$HOST:$PORT"
  fi
fi

mkdir -p "$ROOT_DIR/backend/data"

echo "============================================================"
echo " Firmware Decrypt Web Platform"
echo " URL:      http://$HOST:$PORT"
echo " API Docs: http://$HOST:$PORT/docs"
echo "============================================================"

cd "$ROOT_DIR/backend"
exec "$VENV_PY" -m uvicorn app.main:app \
  --host "$HOST" \
  --port "$PORT" \
  --log-level "${FDW_LOG_LEVEL:-info}"
