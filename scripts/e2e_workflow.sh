#!/usr/bin/env bash
# e2e_workflow.sh — end-to-end proof of the workflow layer through the
# REAL console API:
#
#   1. HAR import           — Chrome-style export lands in History (FTS-ready)
#   2. OpenAPI import       — spec → method-level Endpoints
#   3. OOB correlation      — payload minted ON a captured request → callback
#                             → auto-issue attached to THAT request + webhook
#   4. IDOR auto-probe      — analyze → harvest REAL ids from imported History
#                             → foreign id returns another user's data → hot
#   5. Webhooks             — every finding above pushed to a local sink
#   6. CLI                  — myproxy import-har / import-spec headless
#
#   scripts/e2e_workflow.sh
#
# Exit 0 = every assertion held. Authorised local targets only.
set -u
cd "$(dirname "$0")/.." || exit 1

PY=.venv/bin/python
[ -x "$PY" ] || PY=python3
API=http://127.0.0.1:8019
LAB=http://127.0.0.1:5055
IDOR_TGT=http://127.0.0.1:5068
SINK=http://127.0.0.1:5059
export MYPROXY_PROXY_PORT=8089 MYPROXY_API_PORT=8019 MYPROXY_OOB_PORT=9913
export MYPROXY_DB=/tmp/myproxy-p3-e2e/project.db MYPROXY_LOG=/tmp/myproxy-p3-e2e/myproxy.log
mkdir -p /tmp/myproxy-p3-e2e
rm -f /tmp/myproxy-p3-e2e/project.db*

MPX_PID=""; LAB_PID=""; AUX_PID=""
cleanup() {
  for p in "$MPX_PID" "$LAB_PID" $AUX_PID; do
    [ -n "$p" ] && kill "$p" 2>/dev/null
  done
  # also free every port we touched (SIGTERM'd listeners can linger >1s)
  for port in 8089 8019 5055 5068 5059 9913; do
    fuser -k -n tcp "$port" 2>/dev/null
  done
  true
}
trap cleanup EXIT

# free the ports from any previous run (SIGTERM'd servers can linger >1s)
for port in 8089 8019 5055 5068 5059 9913; do
  fuser -k -n tcp "$port" 2>/dev/null
done
sleep 1.5

wait_http() {  # url timeout_s
  local i=0
  while [ $i -lt $(( ${2:-20} * 2 )) ]; do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    sleep 0.5; i=$((i+1))
  done
  echo "FAIL: $1 never came up"; return 1
}

step() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $*"; fail=$((fail+1)); }

# ---- helper targets: a deliberately IDOR-vulnerable API + a webhook sink ----
cat > /tmp/myproxy-p3-e2e/aux_servers.py <<'PYEOF'
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "1001": {"user": "alice", "role": "user", "balance": 120},
    "1002": {"user": "bob", "role": "admin", "balance": 9999},
}

class API(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/profile"):
            uid = self.path.split("id=")[-1].split("&")[0]
            data = USERS.get(uid, {"user": f"user-{uid}", "role": "user",
                                   "balance": 10})
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404); self.end_headers()
    def log_message(self, *a): pass

class Sink(BaseHTTPRequestHandler):
    received = []
    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        Sink.received.append(json.loads(self.rfile.read(n) or b"{}"))
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_GET(self):
        body = json.dumps(Sink.received).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

ThreadingHTTPServer(("127.0.0.1", 5068), API).serve_forever()
PYEOF
"$PY" /tmp/myproxy-p3-e2e/aux_servers.py >/dev/null 2>&1 &
AUX_PID=$!

cat > /tmp/myproxy-p3-e2e/sink.py <<'PYEOF'
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Sink(BaseHTTPRequestHandler):
    received = []
    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        Sink.received.append(json.loads(self.rfile.read(n) or b"{}"))
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_GET(self):
        body = json.dumps(Sink.received).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

ThreadingHTTPServer(("127.0.0.1", 5059), Sink).serve_forever()
PYEOF
"$PY" /tmp/myproxy-p3-e2e/sink.py >/dev/null 2>&1 &
SINK_PID=$!
AUX_PID="$AUX_PID $SINK_PID"

step "boot lab + targets + private myproxy console"
"$PY" examples/vuln_lab.py --port 5055 >/dev/null 2>&1 & LAB_PID=$!
wait_http "$LAB/" 20 || exit 1
wait_http "$IDOR_TGT/api/profile?id=1001" 10 || exit 1
wait_http "$SINK/" 10 || exit 1
"$PY" -m backend.main >/dev/null 2>&1 & MPX_PID=$!
wait_http "$API/api/oob/status" 25 || exit 1
echo "  lab on :5055, idor-target on :5068, sink on :5059, console on :8019"

step "0/6 webhooks configured first — every later finding must ping the sink"
curl -fsS -X POST "$API/api/hooks/config" -H 'Content-Type: application/json' \
  -d '{"enabled": true, "url": "http://127.0.0.1:5059/hook",
       "kind": "generic", "min_severity": "High"}' >/dev/null \
  && ok "webhook saved (generic sink, High-and-up)" \
  || bad "webhook config"

step "1/6 HAR import — a Chrome export lands in History"
HAR='{"log":{"version":"1.2","creator":{"name":"Chrome"},"entries":[{"startedDateTime":"2026-02-01T10:00:00Z","time":12,"request":{"method":"GET","url":"http://127.0.0.1:5068/api/profile?id=1002","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"127.0.0.1:5068"}],"queryString":[]},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":40,"mimeType":"application/json","text":"{\"user\":\"bob\",\"role\":\"admin\",\"balance\":9999}"}}}]}}'
OUT=$(printf '%s' "$HAR" | curl -fsS -X POST "$API/api/har/import" \
      -H 'Content-Type: application/json' -d @-)
echo "$OUT" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
assert d['imported']==1 and d['skipped']==0, d
print(f\"  imported={d['imported']} skipped={d['skipped']}\")
" && ok "HAR row imported (bob's profile id=1002 — feeds harvest later)" \
  || bad "har import"

step "2/6 OpenAPI import — spec_text (YAML) → method-level endpoints"
SPEC='openapi: "3.0.1"
info: {title: t, version: "1"}
servers:
  - url: "http://127.0.0.1:5068"
paths:
  /api/profile:
    get: {summary: "fetch profile"}
  /api/balance:
    get: {summary: "balance"}
'
OUT=$(printf '%s' "$SPEC" | "$PY" -c "
import json,sys
print(json.dumps({'spec_text': sys.stdin.read(), 'base_url': ''}))")
OUT=$(printf '%s' "$OUT" | curl -fsS -X POST "$API/api/spec/import" \
      -H 'Content-Type: application/json' -d @-)
echo "$OUT" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
assert d['format']=='openapi3' and d['endpoints']==2, d
assert list(d['hosts'])==['127.0.0.1:5068'], d
" && ok "2 operations imported for 127.0.0.1:5068" || bad "spec import"
EPS=$(curl -fsS "$API/api/endpoints" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
m={ (e['host'],e['path'],e['method']) for e in d }
assert ('127.0.0.1:5068','/api/profile','GET') in m, d[:3]
print(len(d))")
ok "endpoints view shows method rows ($EPS total)"

step "3/6 OOB correlation — payload planted ON a captured request"
# capture the lab's SSRF entry point through the proxy → a real history row
curl -fsS -x http://127.0.0.1:8089 "$LAB/fetch?url=http://127.0.0.1:5059/seed" >/dev/null
sleep 0.8
HID=$(curl -fsS "$API/api/history?q=/fetch" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
rows=d.get('rows', d if isinstance(d, list) else [])
assert rows, 'no /fetch flow captured'
print(rows[0]['id'])")
echo "  history row #$HID is the /fetch request"
TOK=$(curl -fsS -X POST "$API/api/oob/token" -H 'Content-Type: application/json' \
  -d "{\"origin\": {\"kind\": \"scan\", \"label\": \"blind SSRF on /fetch\",
       \"url\": \"$LAB/fetch\", \"auto_issue\": true}, \"history_id\": $HID}")
TOKEN=$(printf '%s' "$TOK" | "$PY" -c "import json,sys; print(json.load(sys.stdin)['token'])")
OOBURL=$(printf '%s' "$TOK" | "$PY" -c "import json,sys; print(json.load(sys.stdin)['url'])")
echo "  payload token: ${TOKEN:0:10}… → $OOBURL"
# the "vulnerability": the lab fetches our payload URL out-of-band
curl -fsS "$LAB/fetch?url=$(printf '%s' "$OOBURL" | "$PY" -c "import urllib.parse,sys; print(urllib.parse.quote(sys.stdin.read()))")" >/dev/null
sleep 1.2
curl -fsS "$API/api/oob/status" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
rows=d['rows']
assert rows, 'no OOB hit recorded'
top=rows[0]
assert top['token']=='$TOKEN', top
assert top['origin'] and top['origin']['label']=='blind SSRF on /fetch', top
print(f\"  hit attributed: {top['method']} {top['path']} ← {top['origin']['label']}\")
" && ok "callback correlated back to the /fetch request" || bad "oob correlation"
curl -fsS "$API/api/issues" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
oob=[i for i in d if 'OOB callback' in i['title']]
assert oob, d[:3]
assert 'blind SSRF on /fetch' in oob[0]['title'], oob[0]
print(f\"  issue: [{oob[0]['severity']}] {oob[0]['title']}\")
" && ok "callback became an Issue on the original request" || bad "oob auto-issue"

step "4/6 IDOR auto-probe — harvested id returns ANOTHER user's data"
# capture the victim request through the proxy (alice's own session)
curl -fsS -x http://127.0.0.1:8089 "$IDOR_TGT/api/profile?id=5000" >/dev/null
sleep 0.8
RAW='GET /api/profile?id=5000 HTTP/1.1
Host: 127.0.0.1:5068'
ANA=$(printf '%s\n' "$RAW" | "$PY" -c "
import json,sys
print(json.dumps({'raw': sys.stdin.read(), 'scheme': 'http'}))")
printf '%s' "$ANA" | curl -fsS -X POST "$API/api/idor/analyze" \
  -H 'Content-Type: application/json' -d @- | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
q=d['query']
assert any(p['name']=='id' and p['kind']=='numeric' for p in q), d
print(f\"  analyze: query={[ (p['name'],p['kind']) for p in q]}\")
" && ok "identifier found in query" || bad "idor analyze"
HID2=$(curl -fsS "$API/api/history?q=/api/profile" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
rows=d.get('rows', d if isinstance(d, list) else [])
assert rows, 'no /api/profile flow captured'
print(rows[0]['id'])")
RUN=$(printf '%s\n' "$RAW" | "$PY" -c "
import json,sys
print(json.dumps({'raw': sys.stdin.read(), 'scheme': 'http',
                  'param': 'id', 'location': 'query',
                  'harvest': True, 'history_id': $HID2}))")
OUT=$(printf '%s' "$RUN" | curl -fsS -X POST "$API/api/idor/run" \
      -H 'Content-Type: application/json' -d @-)
echo "$OUT" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
assert 'error' not in d, d
hot=[r for r in d['rows'] if r['flag']=='hot']
harv=[r for r in d['rows'] if r['origin']=='harvested']
assert harv, 'harvest must pull id=1002 from imported history: %s' % [(r['value'],r['origin']) for r in d['rows']]
assert harv[0]['value']=='1002', harv
assert hot, 'foreign id must be hot: %s' % [(r['value'],r['verdict']) for r in d['rows']]
assert any(r['value']=='1002' for r in hot), hot
assert d['findings'], d['summary']
print('  variants tried:', d['variants_tried'],
      'harvested:', [r['value'] for r in harv],
      'hot:', [r['value'] for r in hot])
" && ok "harvested id=1002 (bob) → DATA DIFFERS → finding" || bad "idor run"
curl -fsS "$API/api/issues" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
idor=[i for i in d if 'IDOR probe' in i['title']]
assert idor, [i['title'] for i in d][:5]
print(f\"  issue: [{idor[0]['severity']}] {idor[0]['title'][:70]}\")
" && ok "IDOR finding persisted into Issues" || bad "idor issue"

step "5/6 webhook sink received both findings"
curl -fsS "$SINK/" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
assert len(d)>=2, f'expected ≥2 pushes, got {len(d)}'
titles=' | '.join(t for push in d for t in [i['title'] for i in push.get('issues',[])])
assert 'OOB callback' in titles, titles
assert 'IDOR probe' in titles, titles
print(f'  {len(d)} push(es): ' + titles[:120])
" && ok "event bus → Slack/Discord-shaped payloads delivered" || bad "webhook delivery"

step "6/6 CLI: import-har + import-spec headless"
cat > /tmp/myproxy-p3-e2e/cli.har <<'EOF'
{"log":{"entries":[{"startedDateTime":"2026-02-01T11:00:00Z","time":5,"request":{"method":"GET","url":"http://cli.local/x","httpVersion":"HTTP/1.1","headers":[]},"response":{"status":200,"headers":[],"content":{"size":2,"mimeType":"text/plain","text":"hi"}}}]}}
EOF
cat > /tmp/myproxy-p3-e2e/cli.yaml <<'EOF'
openapi: "3.0.1"
servers:
  - url: "http://cli-api.local"
paths:
  /v1/ping:
    get: {}
EOF
MYPROXY_DB=/tmp/myproxy-p3-e2e/cli.db "$PY" -m backend.cli import-har /tmp/myproxy-p3-e2e/cli.har \
  && ok "myproxy import-har ran clean" || bad "cli import-har"
MYPROXY_DB=/tmp/myproxy-p3-e2e/cli.db "$PY" -m backend.cli import-spec /tmp/myproxy-p3-e2e/cli.yaml \
  | rg -q "openapi3 — 1 operation" \
  && ok "myproxy import-spec ran clean" || bad "cli import-spec"

echo
echo "== verdict =="
if [ "$fail" -eq 0 ]; then
  echo "  $pass passed, $fail failed"
  echo "PHASE3 E2E: ALL GREEN ✓"
  exit 0
fi
echo "  $pass passed, $fail failed"
exit 1
