#!/usr/bin/env bash
# smoke_console.sh — live check of the v4.1 console additions: boot the smuggle
# lab + a private myproxy, run smuggling probes + tlsfp + repeater
# impersonation through the REAL API, verify the page markup, tear down.
set -u
cd "$(dirname "$0")/.." || exit 1
PY=.venv/bin/python
[ -x "$PY" ] || PY=python3
API=http://127.0.0.1:8019
export MYPROXY_PROXY_PORT=8089 MYPROXY_API_PORT=8019 MYPROXY_OOB_PORT=9913
export MYPROXY_DB=/tmp/myproxy-v41-smoke/project.db MYPROXY_LOG=/tmp/myproxy-v41-smoke/myproxy.log
mkdir -p /tmp/myproxy-v41-smoke

LAB=""; MPX=""
cleanup() { for p in "$LAB" "$MPX"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; true; }
trap cleanup EXIT
wait_http() { local i=0; while [ $i -lt $(( ${2:-20} * 2 )) ]; do
  curl -fsS "$1" >/dev/null 2>&1 && return 0; sleep 0.5; i=$((i+1)); done
  echo "FAIL: $1 never came up"; return 1; }
step() { printf '\n== %s ==\n' "$*"; }
pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }

step "boot"
"$PY" examples/smuggle_lab.py >/dev/null 2>&1 & LAB=$!
wait_http "http://127.0.0.1:5056/" 20 || exit 1
"$PY" -m backend.main >/dev/null 2>&1 & MPX=$!
wait_http "$API/api/oob/status" 25 || exit 1
ok "lab + console up"

step "1/5 POST /api/smuggle/run against the CL.TE lab"
curl -fsS -X POST "$API/api/smuggle/run" -H 'Content-Type: application/json' \
     -d '{"url":"http://127.0.0.1:5056","timeout":3}' > /tmp/v41-smuggle.json
"$PY" -c "
import json
d = json.load(open('/tmp/v41-smuggle.json'))
assert d['worst'] == 'vulnerable', d['worst']
by = {r['probe']: r['verdict'] for r in d['results']}
assert by['cl_te_timing'] == 'vulnerable'
print('  verdicts:', by)
" && ok "smuggle API verdict: vulnerable on the CL.TE lab" || bad "smuggle API"

step "2/5 GET /api/tlsfp (fingerprints live + impersonation flag)"
TLSFP=$(curl -fsS "$API/api/tlsfp")
echo "$TLSFP" | "$PY" -c "
import json,sys
d = json.load(sys.stdin)
assert 'fingerprints' in d and 'impersonation_available' in d
print('  fingerprints:', len(d['fingerprints']), '· impersonation_available:', d['impersonation_available'])
" && ok "tlsfp endpoint sane" || bad "tlsfp"

step "3/5 Repeater send with impersonation over the real API"
curl -fsS -X POST "$API/api/repeater/send" -H 'Content-Type: application/json' \
     -d '{"raw":"GET /?q=probe HTTP/1.1\nHost: 127.0.0.1:5056\n\n","scheme":"http","impersonate":"chrome"}' \
     > /tmp/v41-rp.json
"$PY" -c "
import json
d = json.load(open('/tmp/v41-rp.json'))
assert d['status'] == 200, d
assert d.get('impersonated') == 'chrome'
print('  status:', d['status'], '· impersonated:', d['impersonated'], '·', d['ms'], 'ms')
" && ok "repeater impersonation (chrome) works through the API" || bad "repeater impersonation"

step "4/5 frontend markup ships the new controls"
PAGE=$(curl -fsS "$API/")
for needle in 'data-view="smuggle"' 'id="smRun"' 'id="rpImp"' 'id="scImp"'; do
  echo "$PAGE" | grep -qF "$needle" && ok "page contains $needle" || bad "page missing $needle"
done
echo "$PAGE" | "$PY" -c "
import sys, re
html = sys.stdin.read()
scripts = re.findall(r'<script>([\s\S]*?)</script>', html)
assert scripts, 'no inline script found'
open('/tmp/v41-page.js', 'w').write('\n;\n'.join(scripts))
print(f'  extracted {len(scripts)} script block(s), {sum(len(s) for s in scripts)} chars')
"
node --check /tmp/v41-page.js && ok "page JavaScript parses clean (node --check)" || bad "JS syntax"

step "5/5 scope + guard sanity through the API"
curl -fsS -X POST "$API/api/smuggle/run" -H 'Content-Type: application/json' \
     -d '{"url":"http://127.0.0.1:5057","timeout":3,"probes":"te_cl_differential"}' \
     > /tmp/v41-step5.json
"$PY" - <<'EOF' && ok "probe filter + TE.CL verdict" || bad "probe filter"
import json
d = json.load(open('/tmp/v41-step5.json'))
by = {r['probe']: r['verdict'] for r in d['results']}
print('  evidence:', d['results'][1]['evidence'][:220])
print('  detail  :', d['results'][1]['detail'][:220])
assert by['te_cl_differential'] == 'vulnerable', by
assert len(d['results']) == 2, 'probe filter must limit the suite'
print('  probe filter works:', by)
EOF

echo
echo "== verdict =="
echo "  $((pass)) passed, $((fail)) failed"
[ "$fail" -eq 0 ] && echo "V4.1 SMOKE: ALL GREEN ✓" || echo "V4.1 SMOKE: FAILURES ✗"
exit "$fail"
