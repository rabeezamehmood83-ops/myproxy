#!/usr/bin/env bash
# ui_shots_workflow.sh — seed a fresh console with v4.3 data and capture the
# four new/changed views with agent-browser. Single shell: boot → seed →
# shoot → teardown (sandbox recycles background processes between calls).
set -u
cd "$(dirname "$0")/.." || exit 1
PY=.venv/bin/python
export MYPROXY_PROXY_PORT=8089 MYPROXY_API_PORT=8019 MYPROXY_OOB_PORT=9913
export MYPROXY_DB=/tmp/myproxy-shot/project.db MYPROXY_LOG=/tmp/myproxy-shot/myproxy.log
mkdir -p /tmp/myproxy-shot /tmp/workflow-e2e
rm -f /tmp/myproxy-shot/project.db*
API=http://127.0.0.1:8019
OUT=/tmp/workflow-e2e

for p in 8089 8019 9913; do fuser -k -n tcp $p 2>/dev/null; done
sleep 1.2

MPX=""
cleanup() { [ -n "$MPX" ] && kill $MPX 2>/dev/null; agent-browser close >/dev/null 2>&1; fuser -k -n tcp 8019 2>/dev/null; fuser -k -n tcp 8089 2>/dev/null; true; }
trap cleanup EXIT

"$PY" -m backend.main >/dev/null 2>&1 & MPX=$!
for i in $(seq 1 40); do curl -fsS "$API/api/oob/status" >/dev/null 2>&1 && break; sleep 0.5; done

echo "== seed =="
# 1. HAR rows (two real-looking entries)
curl -fsS -X POST "$API/api/har/import" -H 'Content-Type: application/json' -d '{
 "log":{"version":"1.2","creator":{"name":"Chrome"},"entries":[
  {"startedDateTime":"2026-02-01T10:00:00Z","time":42,
   "request":{"method":"GET","url":"http://app.local:3000/api/users","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"app.local:3000"}]},
   "response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":30,"mimeType":"application/json","text":"{\"users\":[\"alice\",\"bob\"]}"}}},
  {"startedDateTime":"2026-02-01T10:00:03Z","time":88,
   "request":{"method":"GET","url":"http://app.local:3000/api/invoices/1041","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"app.local:3000"}]},
   "response":{"status":200,"headers":[],"content":{"size":30,"mimeType":"application/json","text":"{\"invoice\":\"1041\",\"total\":99}"}}}]}}' >/dev/null && echo "  har ok"
# 2. API spec
curl -fsS -X POST "$API/api/spec/import" -H 'Content-Type: application/json' -d '{
 "spec_text":"openapi: \"3.0.1\"\ninfo: {title: t, version: \"1\"}\nservers:\n  - url: \"http://app.local:3000\"\npaths:\n  /api/users:\n    get: {}\n    post: {}\n  /api/users/{id}:\n    get: {}\n    delete: {}\n  /api/invoices/{id}:\n    get: {}\n",
 "base_url":""}' >/dev/null && echo "  spec ok"
# 3. webhook config
curl -fsS -X POST "$API/api/hooks/config" -H 'Content-Type: application/json' \
  -d '{"enabled": true, "url": "https://hooks.slack.com/services/XXX/YYY/zzz", "kind": "slack", "min_severity": "High"}' >/dev/null && echo "  hooks ok"
# 4. OOB token with origin + a callback
TOK=$(curl -fsS -X POST "$API/api/oob/token" -H 'Content-Type: application/json' \
  -d '{"origin": {"kind": "scan", "label": "blind SSRF on /fetch", "url": "http://app.local:3000/fetch", "auto_issue": true}, "history_id": 1}')
T=$(echo "$TOK" | "$PY" -c "import json,sys; print(json.load(sys.stdin)['token'])")
curl -fsS "http://127.0.0.1:9913/$T" >/dev/null && echo "  oob callback ok"

echo "== shoot =="
agent-browser set viewport 1440 900 >/dev/null
agent-browser open "$API/" >/dev/null && agent-browser wait --load networkidle >/dev/null
# dismiss the first-run onboarding overlay if present
agent-browser eval "const b=document.querySelector('#onbOverlay .btn.primary'); if(b) b.click(); undefined" >/dev/null
sleep 0.5
shoot() {  # view, filename, extra-js
  agent-browser eval "gotoView('$1'); undefined" >/dev/null
  sleep 0.7
  [ -n "${3:-}" ] && agent-browser eval "$3" >/dev/null && sleep 0.5
  agent-browser screenshot "$OUT/$2" >/dev/null && echo "  $2"
}
shoot endpoints v43_endpoints.png
shoot oob v43_oob.png
shoot issues v43_issues_webhooks.png
shoot idor v43_idor.png "document.querySelector('#idorRaw').value='GET /api/invoices/1041?invoice_id=1041 HTTP/1.1\nHost: app.local\nCookie: session=mine\n\n'; document.querySelector('#idorAnalyze').click(); undefined"
echo "done"
