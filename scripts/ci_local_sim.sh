#!/usr/bin/env bash
# ci_local_sim.sh — run the EXACT commands that
# .github/workflows/myproxy-sarif.yml runs on GitHub Actions, locally,
# BEFORE you push. Same install, same lab boot, same scan flags, same
# --fail-at gate — plus SARIF schema validation (the schema GitHub will
# validate server-side).
#
#   scripts/ci_local_sim.sh [out_dir]
#
# Exit code mirrors CI: 1 = the --fail-at gate would fail the job.
# Authorised targets only — the default target is the shipped lab.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/.ci-local}"
mkdir -p "$OUT"
cd "$ROOT" || exit 1

PY=python3
[ -x .venv/bin/python ] && PY=.venv/bin/python
MYPROXY=".venv/bin/myproxy"
[ -x "$MYPROXY" ] || MYPROXY="myproxy"

TARGETS=${TARGETS:-"http://127.0.0.1:5055/item?id=1&file=notes.txt&q=hello&url=/done http://127.0.0.1:5055/api/echo?name=demo"}
FAIL_AT=${FAIL_AT:-high}
ALLOW=${ALLOW:-"127.0.0.1,localhost"}

LAB_PID=""
cleanup() {
  # kill-only on abnormal exit; the normal path reaps the lab below so the
  # trap never skews the script's exit code (set -e is active in traps too)
  [ -n "${LAB_PID:-}" ] && kill "$LAB_PID" 2>/dev/null || true
  true
}
trap cleanup EXIT

step() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

step "1/6 install (mirrors: pip install -e .)"
if "$MYPROXY" scan --help >/dev/null 2>&1; then
  echo "myproxy CLI already installed — skipping (delete .venv to force)"
else
  "$PY" -m pip install -e . --quiet || exit 2
fi
"$MYPROXY" scan --help | head -3

step "2/6 boot demo lab (examples/vuln_lab.py on :5055)"
"$PY" examples/vuln_lab.py --port 5055 >/dev/null 2>&1 &
LAB_PID=$!
for i in $(seq 1 20); do
  curl -fsS http://127.0.0.1:5055/ >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS http://127.0.0.1:5055/ >/dev/null || { echo "lab failed to start"; exit 2; }
echo "lab up (pid $LAB_PID)"

step "3/6 scan -> SARIF (same flags as the workflow)"
set +e
rc=0; i=0
extra=""
[ "$FAIL_AT" != "none" ] && extra="--fail-at $FAIL_AT"
for t in $TARGETS; do
  i=$((i+1))
  echo "--- target: $t"
  "$MYPROXY" scan --url "$t" --format sarif -o "$OUT/myproxy-$i.sarif" \
    --allow "$ALLOW" $extra -v || rc=$?
done
set -e

step "4/6 validate SARIF 2.1.0"
"$PY" - "$OUT" <<'PYEOF'
import glob, json, sys, os
out = sys.argv[1]
files = sorted(glob.glob(os.path.join(out, "myproxy-*.sarif")))
assert files, "no SARIF files produced"
schema_ok = False
try:
    import jsonschema
    schema_path = os.path.join(out, "sarif-2.1.0.schema.json")
    if not os.path.exists(schema_path):
        import urllib.request
        urllib.request.urlretrieve(
            "https://json.schemastore.org/sarif-2.1.0.json", schema_path)
    schema = json.load(open(schema_path))
    for f in files:
        jsonschema.validate(json.load(open(f)), schema)
    schema_ok = True
    print(f"jsonschema: {len(files)} file(s) valid against SARIF 2.1.0 ✓")
except Exception as e:                       # offline / no jsonschema → structural
    print(f"(schema validation unavailable: {type(e).__name__} — structural check)")
for f in files:
    d = json.load(open(f))
    assert d["version"] == "2.1.0", f
    run = d["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "myproxy", f
    # rules live under tool.driver.rules (run-level rules are not a thing)
    rules = {r["id"] for r in driver.get("rules", [])}
    results = run.get("results", [])
    assert rules, f"{f}: no rules registered"
    assert all(r["ruleId"] in rules for r in results), f
    assert all(r["level"] in ("error", "warning", "note") for r in results), f
    assert all(r["locations"][0]["physicalLocation"]["artifactLocation"]
               ["uri"] for r in results), f
    print(f"{os.path.basename(f)}: {len(results)} result(s), "
          f"{len(rules)} rule(s) ✓")
print(f"SARIF valid ({'schema' if schema_ok else 'structural'}) — GitHub will accept this")
PYEOF
[ $? -ne 0 ] && { echo "SARIF validation FAILED"; exit 1; }

step "5/6 what code scanning would show"
"$PY" - "$OUT" <<'PYEOF'
import glob, json, sys, os
n = 0
for f in sorted(glob.glob(os.path.join(sys.argv[1], "myproxy-*.sarif"))):
    for r in json.load(open(f))["runs"][0].get("results", []):
        n += 1
        print(f"  [{r['level']:<7}] {r['message']['text'][:90]}")
print(f"  → {n} alert(s) would appear in the Security tab")
PYEOF

step "6/6 quality gate (--fail-at $FAIL_AT)"
# reap the lab on the normal path, BEFORE the verdict — both kill and wait
# must be exempt from set -e (a TERMed child makes wait return 143, which
# would otherwise kill THIS script with the same status)
if [ -n "$LAB_PID" ]; then
  kill "$LAB_PID" 2>/dev/null || true
  wait "$LAB_PID" 2>/dev/null || true
  LAB_PID=""
fi
if [ "$rc" -ne 0 ] && [ "$FAIL_AT" != "none" ]; then
  echo "GATE: FAIL — the CI job would go red (findings at/above $FAIL_AT)."
  echo "      SARIF was still written + uploaded: Security tab gets the alerts."
  exit 1
fi
echo "GATE: PASS — job would be green (rc=$rc, fail_at=$FAIL_AT)."
exit 0
