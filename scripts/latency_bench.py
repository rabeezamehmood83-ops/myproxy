"""Latency bench — publish p50/p95/p99 overhead, not vibes.

Boots a deterministic local lab (corrected ~2 KB body, no network), then
sends N sequential GETs DIRECT and N through the proxy and reports:

    direct p50/p95/p99    proxy p50/p95/p99    overhead per percentile

Honesty rules: sequential requests (no concurrency effects), warm-up
requests excluded from both sides, the same client stack (httpx) for both,
and the lab is local so the numbers measure the PROXY, not the internet.

Run:  python scripts/latency_bench.py --n 300 [--json out.json]
"""
import argparse
import asyncio
import json
import statistics
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

BODY = (b"<html><body>" + b"x" * 2000 + b"</body></html>")
WARMUP = 20


class Lab(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *a):        # silence per-request logging
        pass


def _pctl(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1)))))
    return xs[k]


async def bench(n: int, proxy_port: int, lab_port: int) -> dict:
    url = f"http://127.0.0.1:{lab_port}/"
    px = f"http://127.0.0.1:{proxy_port}"

    async def run(client: httpx.AsyncClient) -> list[float]:
        times = []
        for _ in range(WARMUP + n):
            t0 = time.perf_counter()
            r = await client.get(url)
            dt = time.perf_counter() - t0
            if r.status_code != 200:
                raise RuntimeError(f"lab returned {r.status_code}")
            times.append(dt)
        return times[WARMUP:]

    direct_t = proxy_t = None
    async with httpx.AsyncClient(timeout=10) as c:
        direct_t = await run(c)
    async with httpx.AsyncClient(proxy=px, timeout=20) as c:
        proxy_t = await run(c)

    def stats(xs):
        return {"p50_ms": round(_pctl(xs, 50) * 1000, 2),
                "p95_ms": round(_pctl(xs, 95) * 1000, 2),
                "p99_ms": round(_pctl(xs, 99) * 1000, 2),
                "mean_ms": round(statistics.fmean(xs) * 1000, 2)}

    d, p = stats(direct_t), stats(proxy_t)
    over = {k: round(p[k] - d[k], 2) for k in d}
    return {"n": n, "direct": d, "proxy": p, "overhead_ms": over,
            "overhead_p50_pct": round(
                (p["p50_ms"] / max(0.01, d["p50_ms"]) - 1) * 100, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--proxy-port", type=int, default=8080)
    ap.add_argument("--json", default="")
    a = ap.parse_args()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Lab)
    lab_port = srv.socket.getsockname()[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = asyncio.run(bench(a.n, a.proxy_port, lab_port))
    finally:
        srv.shutdown()
    res["lab_port"] = lab_port
    print(f"\nLatency bench — {a.n} requests per side, local lab "
          f"(127.0.0.1:{lab_port}), warm-up {WARMUP} excluded\n")
    print("| metric | direct | via myproxy | overhead |")
    print("|---|---|---|---|")
    for k in ("p50_ms", "p95_ms", "p99_ms", "mean_ms"):
        print(f"| {k} | {res['direct'][k]} | {res['proxy'][k]} | "
              f"+{res['overhead_ms'][k]} |")
    print(f"\np50 overhead: {res['overhead_p50_pct']}%")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f, indent=1)
        print(f"written: {a.json}")


if __name__ == "__main__":
    main()
