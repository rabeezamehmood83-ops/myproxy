#!/usr/bin/env bash
# e2e_macro.sh — end-to-end proof of login macros + mid-scan auto-reauth:
#   1. boot the lab (has /login → session cookie, /admin = 401 without it)
#   2. boot a private myproxy console
#   3. capture an /admin flow THROUGH THE PROXY (so it lands in history)
#   4. scan it WITHOUT a macro            → expect ZERO findings (all 401)
#   5. save a login macro via the API, test-run it
#   6. scan the SAME flow WITH the macro  → expect the SQLi finding
#      (probes hit 401 → macro replayed mid-scan → retry with fresh jar)
#   7. CLI proof: export the macro JSON, `myproxy scan --login-macro`
#
# Exit 0 = the whole story held. Authorised targets only.
set -u
cd "$(dirname "$0")/.." || exit 1

PY=.venv/bin/python
[ -x "$PY" ] || PY=python3
API=http://127.0.0.1:8019
PROXY=127.0.0.1:8089
LAB=http://127.0.0.1:5055
export MYPROXY_PROXY_PORT=8089 MYPROXY_API_PORT=8019 MYPROXY_OOB_PORT=9913
export MYPROXY_DB=/tmp/myproxy-macro-e2e/project.db MYPROXY_LOG=/tmp/myproxy-macro-e2e/myproxy.log
mkdir -p /tmp/myproxy-macro-e2e
rm -f /tmp/myproxy-macro-e2e/project.db*

MPX_PID=""; LAB_PID=""
cleanup() { for p in "$MPX_PID" "$LAB_PID"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; true; }
trap cleanup EXIT

wait_http() { local i=0; while [ $i -lt 60 ]; do curl -fsS "$1" >/dev/null 2>&1 && return 0; sleep 0.4; i=$((i+1)); done; echo "FAIL: $1 never came up"; return 1; }
step() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }

step "boot lab + console (proxy :8089, api :8019)"
"$PY" examples/vuln_lab.py --port 5055 >/dev/null 2>&1 & LAB_PID=$!
"$PY" -m backend.main >/dev/null 2>&1 & MPX_PID=$!
wait_http "$LAB/" || exit 1
wait_http "$API/api/oob/status" || exit 1
echo "  up"

step "1/6 capture /admin?id=1 through the proxy"
curl -s -x "$PROXY" "$LAB/admin?id=1" >/dev/null   # the 401 IS the capture
HID=""
for i in $(seq 1 20); do
  HID=$(curl -fsS "$API/api/history?q=/admin&limit=1" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
rows=d['rows'] if isinstance(d,dict) else d
print(rows[0]['id'] if rows else '')" 2>/dev/null)
  [ -n "$HID" ] && break
  sleep 0.5
done
[ -n "$HID" ] && ok "flow #$HID captured (401 visible in history)" || { bad "no flow captured"; exit 1; }

step "2/6 scan WITHOUT macro — expect zero findings"
SID=$(curl -fsS -X POST "$API/api/scan/start" -H 'Content-Type: application/json' \
  -d "{\"history_id\":$HID,\"probes\":[\"sqli\",\"reflect\"],\"concurrency\":3}" | "$PY" -c "import json,sys; print(json.load(sys.stdin).get('scan',''))")
for i in $(seq 1 40); do
  DONE=$(curl -fsS "$API/api/scan/$SID" | "$PY" -c "import json,sys; print(int(json.load(sys.stdin).get('done',0)))")
  [ "$DONE" = "1" ] && break; sleep 0.5
done
N0=$(curl -fsS "$API/api/scan/$SID" | "$PY" -c "import json,sys; d=json.load(sys.stdin); print(len(d.get('findings',[])))")
[ "$N0" = "0" ] && ok "unauthenticated scan blind: $N0 findings (all probes 401)" || bad "expected 0 findings, got $N0"

step "3/6 save + test the login macro"
MID=$(curl -fsS -X POST "$API/api/macros" -H 'Content-Type: application/json' -d '{
  "name": "lab-login",
  "scheme": "http",
  "requests": ["POST /login HTTP/1.1\nHost: 127.0.0.1:5055\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 21\n\nuser=admin&pass=admin\n"],
  "expect": {"word": "ok", "status": [200]}
}' | "$PY" -c "import json,sys; print(json.load(sys.stdin).get('id',''))")
[ -n "$MID" ] && ok "macro saved (id $MID)" || { bad "macro save"; exit 1; }
curl -fsS -X POST "$API/api/macros/$MID/test" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
assert d['ok'] is True, d['reason']
assert d['cookies'].get('session'), d
print('  transcript:', [(t['method'], t['url'][:28], t['status']) for t in d['transcript']])
print('  jar:', d['cookie_header'])
" && ok "macro test-run harvested the session cookie" || bad "macro test"

step "4/6 scan WITH macro — probes 401 → reauth mid-scan → SQLi found"
SID2=$(curl -fsS -X POST "$API/api/scan/start" -H 'Content-Type: application/json' \
  -d "{\"history_id\":$HID,\"probes\":[\"sqli\",\"reflect\"],\"concurrency\":3,\"macro_id\":$MID}" | "$PY" -c "import json,sys; print(json.load(sys.stdin).get('scan',''))")
for i in $(seq 1 60); do
  DONE=$(curl -fsS "$API/api/scan/$SID2" | "$PY" -c "import json,sys; print(int(json.load(sys.stdin).get('done',0)))")
  [ "$DONE" = "1" ] && break; sleep 0.5
done
curl -fsS "$API/api/scan/$SID2" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
fs=d.get('findings',[])
print('  findings:', [(f['severity'], f['title'][:44]) for f in fs])
titles=' '.join(f['title'] for f in fs)
assert 'SQL' in titles, 'SQLi finding expected behind auth'
" && ok "auto-reauth worked: SQLi found behind the 401 wall" || bad "macro scan"

step "5/6 CLI: --login-macro with auto-reauth"
curl -fsS "$API/api/macros" | "$PY" -c "
import json,sys
m=json.load(sys.stdin)[0]
json.dump({'name':m['name'],'requests':m['requests'],'expect':m['expect']}, open('/tmp/macro-e2e-export.json','w'))
print('  exported /tmp/macro-e2e-export.json')
"
"$PY" -m backend.cli scan --url "$LAB/admin?id=1" --format json -o /tmp/macro-cli.json \
  --login-macro /tmp/macro-e2e-export.json --allow "127.0.0.1,localhost" \
  --probes sqli,reflect -v 2>&1 | head -6
"$PY" -c "
import json
d=json.load(open('/tmp/macro-cli.json'))
fs=d['findings']
print('  cli findings:', [(f['severity'], f['title'][:40]) for f in fs])
assert any('SQL' in f['title'] for f in fs)
" && ok "headless scan with --login-macro found the SQLi" || bad "cli macro"

step "6/6 the contrast, stated plainly"
echo "  without macro: $N0 findings — the scanner never got past 401"
echo "  with macro:    SQLi found on the same request"
echo "  $pass passed, $fail failed"
[ "$fail" = "0" ] && { echo "MACRO E2E: ALL GREEN ✓"; exit 0; }
exit 1
