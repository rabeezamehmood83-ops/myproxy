#!/usr/bin/env bash
# ── myproxy launcher for Linux / macOS ─────────────────────────
# Creates a virtual environment the first time, installs deps,
# then starts the proxy (:8080) and the console (:8000).
set -e
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
fi

source .venv/bin/activate

echo "Installing dependencies..."
pip install -q -r requirements.txt

echo
echo "================================================"
echo "  Proxy  : http://127.0.0.1:8080"
echo "  Console: http://127.0.0.1:8000   (open this)"
echo "================================================"
echo

python -m backend.main
