#!/usr/bin/env bash
# e2e_smuggle.sh — end-to-end proof of the request-smuggling detector through
# the REAL console API + CLI: boot both vulnerable labs and a private myproxy,
# run the probe suite over the API against each lab, confirm the verdicts,
# confirm the CLI exit-gate, confirm a plain server is NOT flagged, tear down.
#
#   scripts/e2e_smuggle.sh
#
# Exit 0 = every assertion held. Authorised targets only.
set -u
cd "$(dirname "$0")/.." || exit 1

PY=.venv/bin/python
[ -x "$PY" ] || PY=python3
API=http://127.0.0.1:8019
export MYPROXY_PROXY_PORT=8089 MYPROXY_API_PORT=8019 MYPROXY_OOB_PORT=9913
export MYPROXY_DB=/tmp/myproxy-smuggle-e2e/project.db MYPROXY_LOG=/tmp/myproxy-smuggle-e2e/myproxy.log
mkdir -p /tmp/myproxy-smuggle-e2e

MPX_PID=""; LAB_PID=""; PLAIN_PID=""
cleanup() {
  for p in "$MPX_PID" "$LAB_PID" "$PLAIN_PID"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null
  done
  true
}
trap cleanup EXIT

wait_http() {  # url timeout_s
  local i=0
  while [ $i -lt $(( ${2:-20} * 2 )) ]; do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    sleep 0.5; i=$((i+1))
  done
  echo "FAIL: $1 never came up"; return 1
}

step() { printf '\n\033== %s ==\033\n' "$*"; }
pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $*"; fail=$((fail+1)); }

step "boot both smuggling labs + a plain server + private myproxy console"
"$PY" examples/smuggle_lab.py >/dev/null 2>&1 & LAB_PID=$!
wait_http "http://127.0.0.1:5056/" 20 || exit 1
wait_http "http://127.0.0.1:5057/" 20 || exit 1
echo "  CL.TE lab on :5056, TE.CL lab on :5057"
"$PY" -m backend.main >/dev/null 2>&1 & MPX_PID=$!
wait_http "$API/api/oob/status" 25 || exit 1
echo "  console on :8019"

run_suite() {  # url -> writes /tmp/smuggle-last.json
  curl -fsS -X POST "$API/api/smuggle/run" -H 'Content-Type: application/json' \
       -d "{\"url\":\"$1\",\"timeout\":3}" > /tmp/smuggle-last.json
  "$PY" -c "import json;d=json.load(open('/tmp/smuggle-last.json'));print('  worst:',d.get('worst'));[print(f\"  {r['probe']:20s} {r['verdict']:15s} {r['ms']:6d}ms\") for r in d.get('results',[])]"
}

step "1/5 CL.TE lab — timing probe stalls, differential confirms"
run_suite http://127.0.0.1:5056
"$PY" - <<'EOF' && ok "CL.TE lab: cl_te_timing + te_cl_differential both vulnerable" || bad "CL.TE lab verdicts"
import json
d = json.load(open('/tmp/smuggle-last.json'))
by = {r['probe']: r for r in d['results']}
assert d['worst'] == 'vulnerable', d['worst']
assert by['cl_te_timing']['verdict'] == 'vulnerable', by['cl_te_timing']
assert by['te_cl_differential']['verdict'] == 'vulnerable', by['te_cl_differential']
assert by['baseline']['verdict'] == 'not_vulnerable'
EOF

step "2/5 TE.CL lab — differential fires, backend log proves the smuggled request"
run_suite http://127.0.0.1:5057
"$PY" - <<'EOF' && ok "TE.CL lab: te_cl_differential vulnerable" || bad "TE.CL lab verdicts"
import json
d = json.load(open('/tmp/smuggle-last.json'))
by = {r['probe']: r for r in d['results']}
assert d['worst'] == 'vulnerable'
assert by['te_cl_differential']['verdict'] == 'vulnerable', by['te_cl_differential']
EOF
LOG=$(curl -fsS http://127.0.0.1:5057/_log)
echo "$LOG" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
sm=[p for _,p in d['back'] if 'myproxy-smuggle' in p]
print('  backend saw smuggled path:', sm)
assert sm, f'expected smuggled request in backend log: {d}'
" && ok "physical proof: smuggled request present in the lab's back-end log" || bad "backend log proof"

step "3/5 CLI: myproxy smuggle gates with exit 1 on the vulnerable labs"
if "$PY" -m backend.cli smuggle --url http://127.0.0.1:5056 -v >/tmp/smuggle-cli.log 2>&1; then
  bad "CLI should exit 1 on the CL.TE lab"
else
  tail -3 /tmp/smuggle-cli.log | sed 's/^/    /'
  ok "CLI exit-gate fired on the CL.TE lab"
fi
if "$PY" -m backend.cli smuggle --url http://127.0.0.1:5057 >/tmp/smuggle-cli2.log 2>&1; then
  bad "CLI should exit 1 on the TE.CL lab"
else
  tail -2 /tmp/smuggle-cli2.log | sed 's/^/    /'
  ok "CLI exit-gate fired on the TE.CL lab"
fi

step "4/5 plain correctly-framed server — must NOT be flagged vulnerable"
"$PY" - <<'EOF' >/dev/null 2>&1 & PLAIN_PID=$!
import http.server, socketserver, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b=b"plain ok"; self.send_response(200)
        self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        n=int(self.headers.get("Content-Length",0) or 0); self.rfile.read(n)
        b=b"plain post ok"; self.send_response(200)
        self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self,*a): pass
srv=socketserver.TCPServer(("127.0.0.1",5058),H)
srv.serve_forever()
EOF
wait_http "http://127.0.0.1:5058/" 15 || exit 1
run_suite http://127.0.0.1:5058
"$PY" - <<'EOF' && ok "plain server: no vulnerable verdict anywhere (no false positive)" || bad "plain server false positive"
import json
d = json.load(open('/tmp/smuggle-last.json'))
by = {r['probe']: r for r in d['results']}
assert d['worst'] != 'vulnerable', (d['worst'], {k:v['verdict'] for k,v in by.items()})
for p in ('cl_te_timing','te_cl_differential','te_obfuscation'):
    assert by[p]['verdict'] == 'not_vulnerable', (p, by[p]['verdict'])
# cl_cl_dup on python's http.server is honestly 'suspicious' (it accepts dup CL)
EOF

step "5/5 CLI scope guard — non-private host refused without any network touch"
if "$PY" -m backend.cli smuggle --url http://example.com/ >/tmp/smuggle-cli3.log 2>&1; then
  bad "CLI should refuse non-private targets by default"
else
  grep -q "allow-list" /tmp/smuggle-cli3.log && ok "scope guard refused example.com (exit 2)" \
    || { bad "refusal message missing"; cat /tmp/smuggle-cli3.log; }
fi

echo
echo "== verdict =="
echo "  $((pass)) passed, $((fail)) failed"
[ "$fail" -eq 0 ] && echo "SMUGGLE E2E: ALL GREEN ✓" || echo "SMUGGLE E2E: FAILURES ✗"
exit "$fail"
