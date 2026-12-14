#!/bin/bash
# GLOBAL field round: myproxy vs real internet traffic. Fresh ports 8008/8098.
# Portable: operates on the myproxy tree this script lives in (…/myproxy/scripts/).
cd "$(dirname "$0")/.."

# Use the project venv so a fresh `bash scripts/launch_global.sh` works without
# the caller having activated anything. Create + install it the first time,
# exactly like run.sh, then run everything through the venv's interpreter.
if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
  ".venv/bin/python" -m pip install -q -r requirements.txt
fi
PY=".venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3 || command -v python)"

export MYPROXY_PROXY_PORT=8098 MYPROXY_API_PORT=8008
pkill -f "backend.main" 2>/dev/null; sleep 1
rm -f /tmp/mpg.out
setsid nohup "$PY" -m backend.main </dev/null >/tmp/mpg.out 2>&1 &
# Wait for the API to answer instead of a constant sleep (boot time varies).
for i in $(seq 1 30); do
  curl -s -o /dev/null "http://127.0.0.1:8008/" && break
  sleep 1
done
echo "=== alive ==="
ps aux | grep -E "backend.main" | grep -v grep | wc -l
if ! ps aux | grep -E "backend.main" | grep -qv grep; then
  echo "server did not start — output:"; sed -n '1,12p' /tmp/mpg.out
fi
TOK=$(cat .token 2>/dev/null)
echo "=== smokes ==="
curl -s -o /dev/null -w "api-no-token:%{http_code}\n" http://127.0.0.1:8008/api/proxyaddr
curl -s -o /dev/null -w "api-with-token:%{http_code}\n" -H "x-myproxy-token: $TOK" http://127.0.0.1:8008/api/proxyaddr
echo "=== documented reset (clean battlefield for the global round) ==="
curl -s -X POST http://127.0.0.1:8008/api/vault/wipe -H "x-myproxy-token: $TOK" -H "Content-Type: application/json" -d '{"confirm":"DESTROY"}' -w "\nwipe-status:%{http_code}\n"
echo "=== curl client capabilities ==="
curl -V | head -2
