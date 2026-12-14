#!/usr/bin/env bash
# e2e_nuclei.sh — end-to-end proof of the Nuclei template engine through the
# REAL console API: boot the vulnerable lab + a private myproxy, list
# templates, run a job, poll it, download the CSV, tear everything down.
#
#   scripts/e2e_nuclei.sh
#
# Exit 0 = every assertion held. Authorised targets only.
set -u
cd "$(dirname "$0")/.." || exit 1

PY=.venv/bin/python
[ -x "$PY" ] || PY=python3
API=http://127.0.0.1:8019
LAB=http://127.0.0.1:5055
export MYPROXY_PROXY_PORT=8089 MYPROXY_API_PORT=8019 MYPROXY_OOB_PORT=9913
export MYPROXY_DB=/tmp/myproxy-nuclei-e2e/project.db MYPROXY_LOG=/tmp/myproxy-nuclei-e2e/myproxy.log
mkdir -p /tmp/myproxy-nuclei-e2e

MPX_PID=""; LAB_PID=""
cleanup() {
  for p in "$MPX_PID" "$LAB_PID"; do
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

step() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $*"; fail=$((fail+1)); }

step "boot lab + private myproxy console"
"$PY" examples/vuln_lab.py --port 5055 >/dev/null 2>&1 & LAB_PID=$!
wait_http "$LAB/" 20 || exit 1
"$PY" -m backend.main >/dev/null 2>&1 & MPX_PID=$!
wait_http "$API/api/oob/status" 25 || exit 1
echo "  lab on :5055, console on :8019"

step "1/4 template list"
LIST=$(curl -fsS "$API/api/nuclei/list")
echo "$LIST" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
print(f'  dir={d[\"dir\"]}')
print(f'  loaded={d[\"total\"]} selected={len(d[\"templates\"])} problems={len(d[\"problems\"])}')
assert d['total'] >= 8, 'expected the shipped starter set'
assert not d['problems'], f'unexpected problems: {d[\"problems\"][:2]}'
" && ok "shipped starter set loads clean" || bad "template list"

step "2/4 run job (tags=myproxy-lab)"
JOB=$(curl -fsS -X POST "$API/api/nuclei/run" -H 'Content-Type: application/json' \
  -d '{"urls":["'"$LAB"'"],"tags":"myproxy-lab","severity":"low,medium,high,critical","concurrency":4}')
echo "  $JOB"
JID=$(echo "$JOB" | "$PY" -c "import json,sys; print(json.load(sys.stdin).get('job',''))")
[ -n "$JID" ] && ok "job accepted: $JID" || { bad "job start"; exit 1; }

step "3/4 poll to completion"
FINDINGS=""
for i in $(seq 1 60); do
  ST=$(curl -fsS "$API/api/nuclei/$JID")
  DONE=$(echo "$ST" | "$PY" -c "import json,sys; d=json.load(sys.stdin); print(int(d['done']))")
  [ "$DONE" = "1" ] && { FINDINGS="$ST"; break; }
  sleep 0.5
done
[ -n "$FINDINGS" ] && ok "job finished" || { bad "job never finished"; exit 1; }
echo "$FINDINGS" | "$PY" -c "
import json,sys
d=json.load(sys.stdin)
ids=sorted(f['template'] for f in d['findings'])
print('  findings:', d['count'], ids)
print('  stats:', d['stats'])
assert d['count'] == 3, f'expected 3 lab findings, got {d[\"count\"]}'
assert 'myproxy-lab-sqli' in ids and 'myproxy-lab-traversal' in ids \
   and 'myproxy-lab-flow-extractor' in ids
assert d['stats']['skipped_oob'] == 0
" && ok "sqli + traversal + multi-request-flow all captured" || bad "findings"

step "4/4 CSV export"
CSV=$(curl -fsS "$API/api/nuclei/$JID/results.csv")
echo "$CSV" | head -2
echo "$CSV" | "$PY" -c "
import sys
lines=[l for l in sys.stdin.read().splitlines() if l.strip()]
assert len(lines) == 4, f'header + 3 rows expected, got {len(lines)}'
" && ok "CSV export complete" || bad "csv"

step "verdict"
echo "  $pass passed, $fail failed"
[ "$fail" = "0" ] && { echo "NUCLEI E2E: ALL GREEN ✓"; exit 0; }
exit 1
