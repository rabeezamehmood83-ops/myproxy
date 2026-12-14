#!/usr/bin/env python3
"""Live-fire verification of field-report creaks C1-C3 against the real
"Acme Shop" target (examples/target_app.py) — the three CONFIRMED misses
from the field drive must now come back as findings.

C1  /search?q='  → sqlite3.OperationalError traceback → SQL error finding
C3  /download    → single-strip filter eats ../ but ....// bypass wins
C2  /redirect?to → the `to` param is now probed (unit tests pin detection;
    this target's "acme" allowlist legitimately rejects our probe value —
    honest negative)

Runs everything in-process (uvicorn thread) and tears down cleanly.
"""
import importlib.util
import os
import socket
import sys
import threading
import time

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "workspace", "myproxy", "myproxy")
sys.path.insert(0, ROOT)


def load_target():
    spec = importlib.util.spec_from_file_location(
        "target_app", os.path.join(ROOT, "examples", "target_app.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    import asyncio
    import uvicorn
    from backend.active import run_scan, injection_points

    port = free_port()
    target = load_target()
    config = uvicorn.Config(target.app, host="127.0.0.1", port=port,
                            log_level="error")
    server = uvicorn.Server(config)
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(50):                      # wait for the port to accept
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    print(f"acme-shop up on 127.0.0.1:{port}")

    def raw(path):
        return f"GET {path} HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"

    results = {}

    # ---- C1: SQLi — python-style error now in the signature set
    f1 = asyncio.run(run_scan(raw("/search?q=cable"), "http", probes=["sqli"]))
    results["C1 sqli"] = [f for f in f1 if f["probe"] == "sqli"]
    # ---- C3: traversal — single-strip bypass form
    f3 = asyncio.run(run_scan(raw("/download?file=invoice_1001.pdf"), "http",
                              probes=["traversal"]))
    results["C3 traversal"] = [f for f in f3 if f["probe"] == "traversal"]
    # ---- C2: open redirect — `to` is now in the probe set (honest negative
    #      on this target: its allowlist demands 'acme' in the value)
    f2 = asyncio.run(run_scan(raw("/redirect?to=/"), "http",
                              probes=["openredir"]))
    results["C2 openredir"] = [f for f in f2 if f["probe"] == "openredir"]
    pts = injection_points("GET", "/redirect?to=/", "")

    server.should_exit = True
    th.join(timeout=5)

    ok = True
    print("\n=== C1  SQLi (python-style traceback) ===")
    if results["C1 sqli"]:
        f = results["C1 sqli"][0]
        print(f"  ✓ {f['severity']} — {f['title']} (param {f['param']})")
        print(f"    detail: {f['detail'][:110]}")
    else:
        ok = False
        print("  ✗ MISSED — C1 fix failed live")

    print("\n=== C3  Traversal (....// single-strip bypass) ===")
    if results["C3 traversal"]:
        f = results["C3 traversal"][0]
        bypass = "single-strip bypass" in f["detail"]
        print(f"  ✓ {f['severity']} — {f['title']} (param {f['param']}, "
              f"bypass-form finding: {bypass})")
        ok = ok and bypass
    else:
        ok = False
        print("  ✗ MISSED — C3 fix failed live")

    print("\n=== C2  Open redirect (`to` param now probed) ===")
    probed = any(kind == "query" and name == "to" for kind, name in pts)
    print(f"  ✓ `to` in injection points: {probed} — probe sent: "
          f"{len(results['C2 openredir'])} finding(s) (target allowlist "
          f"rejects our value → honest negative; detection pinned by "
          f"test_c2_* unit tests)")
    ok = ok and probed

    print(f"\nVERDICT: {'ALL LIVE CHECKS PASS' if ok else 'FAILURES — do not ship'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
