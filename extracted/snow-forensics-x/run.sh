#!/usr/bin/env bash
# SNOW IMAGE FORENSICS X - local launcher (macOS / Linux). Serves on 127.0.0.1 only (this device).
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null || { echo "Python 3.12+ not found. Install it from python.org, then re-run."; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' || { echo "Python 3.12 or newer is required."; exit 1; }
if [ ! -d .venv ]; then
  echo "First run: creating virtual environment and installing dependencies (needs internet once)..."
  "$PY" -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -r requirements.txt
fi
PORT="${PORT:-8000}"
URL="http://127.0.0.1:${PORT}"
echo "Starting SNOW at ${URL}   (Ctrl+C to stop). Data folder: $(pwd)/snowfx-data"
( sleep 2; (command -v open >/dev/null && open "$URL") || (command -v xdg-open >/dev/null && xdg-open "$URL") || true ) &
exec .venv/bin/python -m snowfx --data ./snowfx-data --host 127.0.0.1 --port "$PORT"
