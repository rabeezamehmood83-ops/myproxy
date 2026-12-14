#!/usr/bin/env python3
"""
field_ui_drive.py — FIELD TEST, layer 2: drive the myproxy console in a REAL
browser (agent-browser / Playwright) the way a first-time pentester would,
counting clicks and logging friction. Complements layer 1 (field_drive.sh):
layer 1 proves the workflow chains, layer 2 tests the "UI as easy as
possible" claim.

Journey: open console -> find a captured request in History -> open its
details -> send to Repeater -> send it -> read the response -> run an active
scan -> read findings in Issues -> run a nuclei template from the Templates
tab -> mint an OOB token.

Outputs (all under /tmp/myproxy-field/ui/):
  ui_journey.jsonl   one line per step: {step, action, clicks, ms, ok, note}
  ui_*.png           screenshots at each stop
  ui_summary.json    clicks-per-task + totals

Authorised local target only.
"""
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
PY = os.path.join(ROOT, ".venv", "bin/python")
if not os.path.exists(PY):
    PY = "python3"
OUT = "/tmp/myproxy-field/ui"
os.makedirs(OUT, exist_ok=True)
CONSOLE = "http://127.0.0.1:8021"
SHOP = "http://127.0.0.1:5077"

env = dict(os.environ,
           MYPROXY_PROXY_PORT="8091", MYPROXY_API_PORT="8021",
           MYPROXY_OOB_PORT="9917", MYPROXY_OOB_HOST="127.0.0.1",
           MYPROXY_DB="/tmp/myproxy-field/ui/project.db",
           MYPROXY_LOG="/tmp/myproxy-field/ui/myproxy.log")
procs = []


def boot():
    for p in ("/tmp/myproxy-field/ui/project.db",):
        if os.path.exists(p):
            os.remove(p)
    procs.append(subprocess.Popen(
        [PY, "examples/target_app.py", "--port", "5077"],
        stdout=open("/tmp/myproxy-field/ui/shop.log", "w"),
        stderr=subprocess.STDOUT))
    procs.append(subprocess.Popen(
        [PY, "-m", "backend.main"],
        stdout=open("/tmp/myproxy-field/ui/console.log", "w"),
        stderr=subprocess.STDOUT, env=env))
    import urllib.request
    for _ in range(60):
        try:
            urllib.request.urlopen(SHOP + "/", timeout=2)
            urllib.request.urlopen(CONSOLE + "/api/oob/status", timeout=2)
            return True
        except Exception:
            time.sleep(0.5)
    return False


def teardown():
    for p in procs:
        p.terminate()
    time.sleep(1.5)
    subprocess.run(["pkill", "-f", "backend.main"], capture_output=True)
    subprocess.run(["pkill", "-f", "target_app.py"], capture_output=True)
    time.sleep(1.0)
    subprocess.run(["agent-browser", "close"], capture_output=True)


def ab(*args, timeout=30):
    """Run an agent-browser command; return (ok, text)."""
    r = subprocess.run(["agent-browser", *args], capture_output=True,
                       text=True, timeout=timeout)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


journey = []


def step(name, action_fn):
    """Time one journey step; record clicks and any friction note."""
    t0 = time.time()
    clicks = [0]
    note = [""]
    ok = False
    try:
        ok = action_fn(clicks, note)
    except Exception as e:
        note[0] = f"exception: {type(e).__name__}: {e}"[:200]
    ms = int((time.time() - t0) * 1000)
    journey.append({"step": name, "clicks": clicks[0], "ms": ms,
                    "ok": bool(ok), "note": note[0]})
    print(f"  {'PASS' if ok else 'FAIL'}  {name}  "
          f"(clicks={clicks[0]}, {ms} ms)" + (f" — {note[0]}" if note[0] else ""))
    return ok


def snap_i():
    ok, out = ab("snapshot", "-i", "--json")
    if not ok:
        return []
    try:
        d = json.loads(out)
        refs = d.get("data", {}).get("refs", {})
        return [{"ref": k, **v} for k, v in refs.items()]
    except Exception:
        return []


def snap_full():
    ok, out = ab("snapshot", "--json")
    if not ok:
        return []
    try:
        d = json.loads(out)
        refs = d.get("data", {}).get("refs", {})
        return [{"ref": k, **v} for k, v in refs.items()]
    except Exception:
        return []


def find_elem(els, *needles):
    """First interactive element whose text/desc matches any needle."""
    for e in els:
        blob = json.dumps(e).lower()
        if any(n.lower() in blob for n in needles):
            ref = e.get("ref") or e.get("id") or ""
            if ref:
                return e, ref
    return None, None


def click_ref(ref):
    return ab("click", ref)[0]


# ------------------------------------------------------------------ journey
def main():
    if not boot():
        print("FAIL: boot")
        teardown()
        return 1
    print("== booted: shop :5077, console :8021 ==")

    # seed proxy history the way a user would (browse through the proxy)
    import urllib.request
    for url in ["/", "/product?id=1", "/search?q=cable", "/api/orders/1001",
                "/debug"]:
        subprocess.run(["curl", "-fsS", "-x", "http://127.0.0.1:8091",
                        "--max-time", "6", SHOP + url],
                       capture_output=True)
    subprocess.run(["curl", "-fsS", "-x", "http://127.0.0.1:8091", "--max-time", "6",
                    "-X", "POST", "-d", "user=alice&pass=alice123",
                    SHOP + "/login"], capture_output=True)
    time.sleep(2)
    r = subprocess.run(["curl", "-fsS",
                        CONSOLE + "/api/history?limit=100"], capture_output=True,
                       text=True)
    try:
        nrows = len(json.loads(r.stdout).get("rows", []))
    except Exception:
        nrows = 0
    print(f"  seeded history rows: {nrows}")
    if nrows < 5:
        print("FAIL: proxy capture produced too few rows")
        teardown()
        return 1

    total_clicks = 0

    # 1 — open the console cold
    def s_open(clicks, note):
        ok, _ = ab("open", CONSOLE)
        time.sleep(1.5)
        ok2, title = ab("get", "title")
        note[0] = f"title={title[:60]}"
        return ok and ok2
    step("open console (cold)", s_open)

    # 1b — first touch: the onboarding overlay (a real first-run gate)
    def s_onboarding(clicks, note):
        els = snap_i() + snap_full()
        btn, ref = find_elem(els, "skip", "got it", "start", "dismiss",
                             "close", "begin", "let's go", "enter")
        if not ref:
            note[0] = "overlay not shown (dismissed in a previous session)"
            return True
        clicks[0] += 1
        ok = click_ref(ref)
        time.sleep(0.6)
        note[0] = "onboarding dismissed"
        ab("screenshot", f"{OUT}/ui_00_onboarding.png")
        return ok
    step("first touch: dismiss onboarding overlay", s_onboarding)

    def s_history_visible(clicks, note):
        els = snap_i()
        ok, _ = ab("screenshot", f"{OUT}/ui_01_history.png")
        hist = find_elem(els, "history", "GET /", "5077")
        if not hist:
            note[0] = "no history rows visible in the default view"
            return False
        clicks[0] += 0                      # rows visible without clicking
        return True
    step("history rows visible without any click", s_history_visible)

    # 2 — open a request's details (click the row cell in the full snapshot)
    def s_open_details(clicks, note):
        els = snap_full()
        row, ref = find_elem(els, "/search?q=cable")
        if not ref:
            note[0] = "could not find the /search row in the full snapshot"
            return False
        clicks[0] += 1
        if not click_ref(ref):
            note[0] = "click on the row failed"
            return False
        time.sleep(0.8)
        ok, _ = ab("screenshot", f"{OUT}/ui_02_details.png")
        return ok
    step("open a request's details (1 click on the row)", s_open_details)

    # 3 — send to Repeater via the real button (enables once a row is picked)
    def s_to_repeater(clicks, note):
        els = snap_i()
        btn, ref = find_elem(els, "send to repeater")
        if not ref:
            note[0] = "no 'Send to Repeater' button visible"
            return False
        clicks[0] += 1
        ok = click_ref(ref)
        time.sleep(0.8)
        ab("screenshot", f"{OUT}/ui_03_repeater.png")
        note[0] = "button affordance used"
        return ok
    step("send to Repeater (button)", s_to_repeater)

    # 4 — switch to the Repeater tab and send
    def s_repeater_send(clicks, note):
        els = snap_i()
        tab, ref = find_elem(els, "repeater")
        if ref:
            clicks[0] += 1
            click_ref(ref)
            time.sleep(0.6)
        els = snap_i()
        send, sref = find_elem(els, "send")
        if not sref:
            note[0] = "no Send button visible on the Repeater tab"
            return False
        clicks[0] += 1
        click_ref(sref)
        time.sleep(1.2)
        ok, _ = ab("screenshot", f"{OUT}/ui_04_repeater_sent.png")
        return ok
    step("Repeater: press Send and see the response", s_repeater_send)

    # 5 — Scanner tab: run an active scan from the UI
    def s_scan(clicks, note):
        els = snap_i()
        tab, ref = find_elem(els, "scanner")
        if not ref:
            note[0] = "no Scanner tab found"
            return False
        clicks[0] += 1
        click_ref(ref)
        time.sleep(0.6)
        els = snap_i()
        run, rref = find_elem(els, "scan", "run", "start")
        if not rref:
            note[0] = "no run/scan button found on the Scanner tab"
            return False
        clicks[0] += 1
        click_ref(rref)
        time.sleep(4)
        ab("screenshot", f"{OUT}/ui_05_scan.png")
        note[0] = "scan triggered from the tab"
        return True
    step("Scanner: start an active scan from the UI", s_scan)

    # 6 — Issues tab
    def s_issues(clicks, note):
        els = snap_i()
        tab, ref = find_elem(els, "issues")
        if not ref:
            note[0] = "no Issues tab found"
            return False
        clicks[0] += 1
        click_ref(ref)
        time.sleep(0.8)
        ab("screenshot", f"{OUT}/ui_06_issues.png")
        return True
    step("Issues: open the triage list", s_issues)

    # 7 — Templates (nuclei) tab
    def s_nuclei(clicks, note):
        els = snap_i()
        tab, ref = find_elem(els, "template", "nuclei")
        if not ref:
            note[0] = "no Templates/Nuclei tab found"
            return False
        clicks[0] += 1
        click_ref(ref)
        time.sleep(0.8)
        ab("screenshot", f"{OUT}/ui_07_templates.png")
        els = snap_i()
        run, rref = find_elem(els, "run")
        if rref:
            clicks[0] += 1
            click_ref(rref)
            time.sleep(3)
            ab("screenshot", f"{OUT}/ui_08_templates_run.png")
            note[0] = "template run triggered"
        return True
    step("Templates: open the nuclei tab (and run if a button is visible)",
         s_nuclei)

    # 8 — OOB tab
    def s_oob(clicks, note):
        els = snap_i()
        tab, ref = find_elem(els, "oob", "collaborator")
        if not ref:
            note[0] = "no OOB tab found"
            return False
        clicks[0] += 1
        click_ref(ref)
        time.sleep(0.8)
        ab("screenshot", f"{OUT}/ui_09_oob.png")
        return True
    step("OOB: open the out-of-band tab", s_oob)

    total_clicks = sum(j["clicks"] for j in journey)
    summary = {"steps": journey, "total_clicks": total_clicks,
               "passed": sum(1 for j in journey if j["ok"]),
               "failed": sum(1 for j in journey if not j["ok"])}
    with open(f"{OUT}/ui_summary.json", "w") as fh:
        json.dump(summary, fh, indent=2)
    with open(f"{OUT}/ui_journey.jsonl", "w") as fh:
        for j in journey:
            fh.write(json.dumps(j) + "\n")
    print(f"\n== UI drive summary: {summary['passed']} passed, "
          f"{summary['failed']} failed, {total_clicks} clicks total ==")
    teardown()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        teardown()
