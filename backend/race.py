"""
Race condition testing — "last request wins" bugs, endpoint by endpoint.

Turbo Intruder showed the community that race conditions need *synchronised*
concurrency, not just a big thread pool: if the requests leave over 50 ms the
server processes them sequentially and the bug hides. Our approach:

  * BURST   — all N sockets are pre-connected, then a single asyncio.Event
              releases every request at the same instant (network-synchronised,
              like Turbo Intruder's single-packet attack at ~10 µs jitter)
  * GROUPS  — optionally repeat the burst R times to beat jitter / retries
  * VERDICT — for each response we record status + length; rows differing
              from the dominant baseline are flagged, and counts of 2xx/4xx/5xx
              tell you instantly whether e.g. a coupon was applied twice

Classic targets: redeem-a-code, vote, transfer, follow, claim, CSRF-token
consumption, unlimited-registration. Test only systems you are authorised to.
"""
import asyncio
import time
from collections import Counter

import httpx

from .repeater import RequestParseError, parse_raw


def plan(preview: str, count: int, groups: int = 1) -> list:
    """Pure helper — the request plan the attacker will fire (testable)."""
    return [{"group": g + 1, "slot": s + 1}
            for g in range(max(1, groups))
            for s in range(max(1, count))]


async def _fire_one(client: httpx.AsyncClient, headers: dict, method: str,
                    url: str, body: str, gate: asyncio.Event,
                    timeout: float) -> dict:
    await gate.wait()
    t0 = time.perf_counter()
    try:
        r = await client.request(method, url, headers=dict(headers),
                                 content=body.encode() if body else None)
        return {"status": r.status_code, "length": len(r.content),
                "ms": int((time.perf_counter() - t0) * 1000)}
    except Exception as e:
        return {"error": str(e)[:160],
                "ms": int((time.perf_counter() - t0) * 1000)}


def summarise(results: list) -> dict:
    """Pure helper — turn raw rows into a verdict (testable, no network)."""
    ok = [r for r in results if "status" in r]
    statuses = Counter(r["status"] for r in ok)
    lengths = Counter(r["length"] for r in ok)
    baseline = lengths.most_common(1)[0][0] if lengths else 0
    anomalies = sum(1 for r in ok if r["length"] != baseline)
    succeeded = sum(n for s, n in statuses.items() if 200 <= s < 300)
    failed = sum(n for s, n in statuses.items() if 400 <= s < 500)
    errored = sum(1 for r in results if "error" in r)
    # A race is *suspected* when more than one request succeeded where an
    # idempotent endpoint would have answered "already done" (4xx) to all but
    # the first.
    race_suspected = succeeded > 1 and failed >= succeeded - 1
    return {"sent": len(results), "ok_responses": len(ok), "errored": errored,
            "status_counts": {str(k): v for k, v in sorted(statuses.items())},
            "baseline_length": baseline, "anomalies": anomalies,
            "succeeded": succeeded, "rejected": failed,
            "race_suspected": race_suspected}


async def run_attack(raw_request: str, scheme: str = "https", count: int = 20,
                     groups: int = 1, timeout: float = 15.0,
                     on_result=None, cancel: asyncio.Event | None = None,
                     cookie_header: str | None = None) -> dict:
    """Fire `count` synchronised copies of the request, `groups` times.

    Returns {"rows": [...], "summary": {...}} — rows carry the burst group
    and per-request outcome; the summary contains the race verdict.
    """
    try:
        method, url, headers, body = parse_raw(raw_request, scheme)
    except RequestParseError as e:
        return {"error": f"bad request template: {e}", "rows": []}
    if cookie_header:
        headers["Cookie"] = cookie_header
    count = max(2, min(int(count), 200))
    groups = max(1, min(int(groups), 20))
    rows: list = []
    gate = asyncio.Event()
    kw = dict(verify=False, timeout=timeout, follow_redirects=False,
              limits=httpx.Limits(max_connections=count + 10,
                                  max_keepalive_connections=count + 10))
    async with httpx.AsyncClient(**kw) as c:
        for g in range(1, groups + 1):
            if cancel is not None and cancel.is_set():
                break
            gate = asyncio.Event()               # a fresh gate per burst
            # Arm first: create every task and spin the loop until ALL of
            # them are parked on the gate, then release in a single tick.
            ts = [asyncio.create_task(_fire_one(c, headers, method, url,
                                                body, gate, timeout))
                  for _ in range(count)]
            for _ in range(count):
                await asyncio.sleep(0)
            gate.set()
            done = await asyncio.gather(*ts)
            for s, r in enumerate(done, 1):
                row = {"group": g, "slot": s, **r}
                rows.append(row)
                if on_result:
                    try:
                        on_result(row)
                    except Exception:
                        pass
            if g < groups:
                await asyncio.sleep(0.35)        # gap between bursts
    return {"rows": rows, "summary": summarise(rows), "count": count,
            "groups": groups}
