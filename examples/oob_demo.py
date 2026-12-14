"""
oob_demo.py — prove myproxy's OOB listener against a real blind-SSRF lab.

Two ways to run:

  # 1. Against the console you already run (OOB auto-starts with myproxy):
  python examples/oob_demo.py

  # 2. Fully self-contained: boots a private myproxy on demo ports, runs
  #    the lab, fires the payloads, verifies the callbacks, tears down:
  python examples/oob_demo.py --boot

What it proves, in order:
  [0] manual baseline — a plain GET to the payload URL lands in the OOB tab
  [1] classic blind SSRF  — lab /fetch?url=<payload> (response fully blind)
  [2] path-mangling SSRF  — lab appends its own path; the token is still
      extracted and the interaction still credited
  [3] no-egress variant   — Host header carries the token (<token>.oob);
      the hit is captured with its Host header

Exit code 0 = every callback landed. Authorised testing only.
"""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
DEMO_PROXY_PORT, DEMO_API_PORT, DEMO_OOB_PORT = 8088, 8018, 9911
LAB_PORT = 5055


def log(msg: str) -> None:
    print(msg, flush=True)


def wait_free(port: int, timeout: float = 10.0) -> None:
    """Wait until `port` is bindable (mitmproxy can release :8080 late)."""
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", port))
            s.close()
            return
        except OSError:
            s.close()
            time.sleep(0.4)
    raise SystemExit(f"port {port} still busy after {timeout}s")


def wait_http(url: str, timeout: float = 30.0) -> None:
    end = time.time() + timeout
    err = ""
    while time.time() < end:
        try:
            if httpx.get(url, timeout=2.0).status_code == 200:
                return
        except Exception as e:
            err = str(e)
        time.sleep(0.4)
    raise SystemExit(f"{url} never came up ({err})")


def poll_hits(api: str, want, timeout: float = 12.0) -> dict | None:
    """Poll /api/oob/hits until `want(hit)` matches a row."""
    end = time.time() + timeout
    while time.time() < end:
        hits = httpx.get(f"{api}/api/oob/hits?limit=200", timeout=5).json()
        for h in hits:
            if want(h):
                return h
        time.sleep(0.5)
    return None


def show(hits: list) -> None:
    log("  ts       remote            method path")
    for h in hits[:8]:
        log("  {:<8} {:<16} {:<6} {:<40} [{}]".format(
            time.strftime("%H:%M:%S", time.localtime(h.get("ts", 0))),
            (h.get("remote") or "")[:16], (h.get("method") or "")[:6],
            (h.get("path") or "")[:40], (h.get("note") or "")))
        if h.get("hosthdr"):
            log(f"           hosthdr: {h['hosthdr']}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=f"http://127.0.0.1:{DEMO_API_PORT}")
    ap.add_argument("--boot", action="store_true",
                    help="boot a private myproxy on demo ports")
    ap.add_argument("--lab-port", type=int, default=LAB_PORT)
    a = ap.parse_args()
    api = a.api.rstrip("/")

    mp, lab = None, None
    try:
        if a.boot:
            for p in (DEMO_PROXY_PORT, DEMO_API_PORT, DEMO_OOB_PORT,
                      a.lab_port):
                wait_free(p)
            log(f"[boot] starting private myproxy "
                f"(api :{DEMO_API_PORT}, oob :{DEMO_OOB_PORT})")
            env = dict(os.environ,
                       MYPROXY_PROXY_PORT=str(DEMO_PROXY_PORT),
                       MYPROXY_API_PORT=str(DEMO_API_PORT),
                       MYPROXY_OOB_PORT=str(DEMO_OOB_PORT))
            mp = subprocess.Popen([sys.executable, "-m", "backend.main"],
                                  cwd=ROOT, env=env,
                                  stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
            wait_http(f"{api}/api/oob/status")

        # lab (blind-SSRF app)
        log(f"[boot] starting blind-SSRF lab on :{a.lab_port}")
        lab = subprocess.Popen(
            [sys.executable, str(ROOT / "examples" / "vuln_lab.py"),
             "--port", str(a.lab_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_http(f"http://127.0.0.1:{a.lab_port}/")

        st = httpx.get(f"{api}/api/oob/status", timeout=5).json()
        if not st.get("running"):
            httpx.post(f"{api}/api/oob/start", timeout=5)
            st = httpx.get(f"{api}/api/oob/status", timeout=5).json()
        oob_host = st.get("lan_ip") or "127.0.0.1"
        oob_port = st.get("port")
        log(f"[oob]  listener up on {oob_host}:{oob_port}")

        tok_doc = httpx.post(f"{api}/api/oob/token", timeout=5).json()
        tok, payload = tok_doc["token"], tok_doc["url"]
        log(f"[oob]  payload: {payload}")

        results, ok = [], True

        def record(label, hit, expect_note):
            nonlocal ok
            good = hit is not None
            ok = ok and good
            results.append((label, good))
            log(f"[{'PASS' if good else 'FAIL'}] {label}: "
                f"{json.dumps(hit, default=str)[:220] if hit else 'no callback seen'}")

        # [0] manual baseline — straight from this script, no app involved
        httpx.get(payload, timeout=5)
        record("0 direct callback", poll_hits(api, lambda h: h.get("token") == tok),
               "known token")

        # [1] classic blind SSRF via the lab — response reveals nothing
        r = httpx.get(f"http://127.0.0.1:{a.lab_port}/fetch",
                      params={"url": payload}, timeout=10)
        log(f"[lab]  /fetch answered {r.status_code} (blind: {r.text})")
        record("1 blind SSRF callback",
               poll_hits(api, lambda h: h.get("token") == tok
                         and h.get("remote") not in (None, "")
                         and h.get("method") == "GET"),
               "known token")

        # [2] the lab appends its own path — token survives the mangling
        httpx.get(f"http://127.0.0.1:{a.lab_port}/fetch-append",
                  params={"url": payload}, timeout=10)
        record("2 path-appended callback",
               poll_hits(api, lambda h: (h.get("path") or "")
                         == f"/{tok}/admin/health"),
               "known token, path preserved")

        # [3] no-egress style: token only in the Host header
        r = httpx.get(f"http://127.0.0.1:{a.lab_port}/fetch-header",
                      params={"host": tok_doc["header_url"],
                              "to": f"{oob_host}:{oob_port}"}, timeout=10)
        log(f"[lab]  /fetch-header answered {r.status_code} (blind: {r.text})")
        record("3 Host-header callback",
               poll_hits(api, lambda h: (tok + ".oob") in (h.get("hosthdr") or "")),
               "host header carries token")

        hits = httpx.get(f"{api}/api/oob/hits?limit=200", timeout=5).json()
        log(f"\n[oob]  OOB tab contents ({len(hits)} interactions):")
        show(hits)

        log("")
        for label, good in results:
            log(f"  {'PASS' if good else 'FAIL'}  {label}")
        log("OOB demo: " + ("ALL CALLBACKS LANDED ✓" if ok else "MISSED CALLBACKS ✗"))
        return 0 if ok else 1

    finally:
        for proc, name in ((lab, "lab"), (mp, "myproxy")):
            if proc and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=6)
                    if name == "myproxy":
                        log(f"[teardown] myproxy shut down cleanly "
                            f"(exit={proc.returncode})")
                except subprocess.TimeoutExpired:
                    proc.kill()
                    log(f"[teardown] {name} killed (hard)")


if __name__ == "__main__":
    sys.exit(main())
