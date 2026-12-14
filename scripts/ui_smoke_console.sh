#!/usr/bin/env bash
# ui_smoke_console.sh — REAL browser smoke of the console: boot lab+console,
# drive the Smuggling tab end-to-end in Chromium (click nav, fill target, run
# probes, read verdict pills), check Repeater impersonation dropdown, archive
# a screenshot. Single shell (sandbox recycles background processes).
set -u
cd "$(dirname "$0")/.." || exit 1
PY=.venv/bin/python
[ -x "$PY" ] || PY=python3
API=http://127.0.0.1:8019
export MYPROXY_PROXY_PORT=8089 MYPROXY_API_PORT=8019 MYPROXY_OOB_PORT=9913
export MYPROXY_DB=/tmp/myproxy-ui-smoke/project.db MYPROXY_LOG=/tmp/myproxy-ui-smoke/myproxy.log
mkdir -p /tmp/myproxy-ui-smoke

LAB=""; MPX=""
cleanup() { for p in "$LAB" "$MPX"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  agent-browser close >/dev/null 2>&1; true; }
trap cleanup EXIT
wait_http() { local i=0; while [ $i -lt $(( ${2:-20} * 2 )) ]; do
  curl -fsS "$1" >/dev/null 2>&1 && return 0; sleep 0.5; i=$((i+1)); done
  echo "FAIL: $1 never came up"; return 1; }
pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }

echo "== boot lab + console =="
"$PY" examples/smuggle_lab.py >/dev/null 2>&1 & LAB=$!
wait_http "http://127.0.0.1:5056/" 20 || exit 1
"$PY" -m backend.main >/dev/null 2>&1 & MPX=$!
wait_http "$API/api/oob/status" 25 || exit 1
ok "lab :5056/:5057 + console :8019 up"

echo "== open console in Chromium =="
agent-browser open "$API/" >/dev/null 2>&1
agent-browser wait --load networkidle >/dev/null 2>&1
T=$(agent-browser get text "body" 2>/dev/null | head -c 60)
[ -n "$T" ] && ok "page rendered (body text present)" || bad "page render"
# dismiss the first-run welcome modal so the UI is interactive
agent-browser eval "document.querySelector('#onbStart') && document.querySelector('#onbStart').click()" >/dev/null 2>&1
sleep 0.3

echo "== JS console errors on load =="
ERRS=$(agent-browser errors 2>/dev/null)
if [ -z "$ERRS" ]; then ok "zero page errors on load"; else
  echo "$ERRS" | head -5; bad "page errors present"; fi

echo "== Smuggling tab: navigate + run probes in the browser =="
agent-browser eval "document.querySelector('.nav[data-view=\"smuggle\"]').click()" >/dev/null 2>&1
sleep 0.3
agent-browser eval "document.querySelector('#smUrl').value='http://127.0.0.1:5056'; document.querySelector('#smTimeout').value='3'; document.querySelector('#smRun').click()" >/dev/null 2>&1
agent-browser wait --text "worst verdict" --timeout 20000 >/dev/null 2>&1 || sleep 8
META=$(agent-browser get text '#smMeta' 2>/dev/null)
echo "  meta: $META"
echo "$META" | grep -q "worst verdict: vulnerable" \
  && ok "browser-run of the probes reports vulnerable (CL.TE lab)" \
  || bad "smuggle tab run ($META)"
NPILLS=$(agent-browser get count '#smList .issue' 2>/dev/null)
[ "${NPILLS:-0}" -ge 6 ] && ok "$NPILLS probe cards rendered" || bad "probe cards ($NPILLS)"

echo "== Repeater: impersonation dropdown present + persisted =="
agent-browser eval "document.querySelector('.nav[data-view=\"repeater\"]').click()" >/dev/null 2>&1
sleep 0.3
V=$(agent-browser eval "document.querySelector('#rpImp') ? document.querySelector('#rpImp').options.length : 0" 2>/dev/null)
[ "${V:-0}" -ge 5 ] && ok "rpImp dropdown rendered ($V options)" || bad "rpImp dropdown ($V)"
agent-browser eval "document.querySelector('#rpImp').value='chrome'; document.querySelector('#rpImp').onchange({target:document.querySelector('#rpImp')})" >/dev/null 2>&1
sleep 0.8
V2=$(agent-browser eval "JSON.parse(localStorage.getItem('rpTabs')||'[]').length" 2>/dev/null)
# persistence goes to the backend, not localStorage — verify via API instead
TABS=$(curl -fsS "$API/api/repeater/tabs" 2>/dev/null)
echo "$TABS" | grep -q '"impersonate":"chrome"' \
  && ok "impersonation choice persisted to the backend" \
  || { echo "  tabs: ${TABS:0:120}"; bad "impersonation persistence"; }

echo "== screenshot for the archive =="
mkdir -p /tmp/smuggle-e2e
agent-browser eval "document.querySelector('.nav[data-view=\"smuggle\"]').click()" >/dev/null 2>&1
sleep 0.5
agent-browser screenshot /tmp/smuggle-e2e/smuggling-tab.png >/dev/null 2>&1 \
  && ok "screenshot archived: download/smuggle-e2e/smuggling-tab.png" || bad "screenshot"

echo
echo "== verdict =="
echo "  $((pass)) passed, $((fail)) failed"
[ "$fail" -eq 0 ] && echo "UI SMOKE: ALL GREEN ✓" || echo "UI SMOKE: FAILURES ✗"
exit "$fail"
