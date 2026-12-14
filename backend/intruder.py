"""
Intruder  — four attack modes, streaming results, cancellation, and
built-in anomaly detection.

 had Sniper + Battering-ram and one blocking POST that returned the whole
result set.  adds:

  * Pitchfork     — position i gets payload i from its own list (concurrent pairs)
  * Cluster bomb  — every combination across positions (Cartesian product)
  * Streaming     — the API starts an attack in the background and every result
                    is pushed to the UI over the WebSocket the moment it lands
  * Stop button   — attacks can be cancelled mid-flight
  * Anomaly flag  — responses whose (status, length) differs from the most
                    common baseline are marked, so you see the interesting
                    row immediately instead of eyeballing lengths like in Burp

Always rate-limited (concurrency + delay). Point it only at systems you are
authorised to test.
"""
import asyncio
import hashlib
import itertools
import re
import time
from collections import Counter
from urllib.parse import quote

import httpx

from .repeater import parse_raw

MARK = re.compile(r"§(.*?)§", re.S)

MODES = ("sniper", "ram", "pitchfork", "cluster_bomb")

# Payload processors — : transformations applied to every payload before
# it is placed into the template. Burp calls these "payload processing rules";
# here they are one dropdown + prefix/suffix, which covers 90% of daily use.
PROCESSORS = ("none", "uppercase", "lowercase", "md5", "sha1", "sha256",
              "b64", "url_encode")


def process_payload(p: str, processor: str = "none", prefix: str = "",
                    suffix: str = "") -> str:
    if processor == "uppercase":
        p = p.upper()
    elif processor == "lowercase":
        p = p.lower()
    elif processor == "md5":
        p = hashlib.md5(p.encode()).hexdigest()
    elif processor == "sha1":
        p = hashlib.sha1(p.encode()).hexdigest()
    elif processor == "sha256":
        p = hashlib.sha256(p.encode()).hexdigest()
    elif processor == "b64":
        import base64
        p = base64.b64encode(p.encode()).decode()
    elif processor == "url_encode":
        p = quote(p, safe="")
    return prefix + p + suffix


def _positions(template: str) -> int:
    return len(list(MARK.finditer(template)))


def _render(template: str, spots: list, values: dict[int, str]) -> str:
    out, last = [], 0
    for j, m in enumerate(spots):
        out.append(template[last:m.start()])
        out.append(values.get(j, m.group(1)))
        last = m.end()
    out.append(template[last:])
    return "".join(out)


def sniper(template: str, payload_sets: list):
    """One position at a time, others keep their original value."""
    spots = list(MARK.finditer(template))
    for i in range(len(spots)):
        for p in payload_sets[0]:
            yield i, p, _render(template, spots, {i: p})


def battering_ram(template: str, payload_sets: list):
    """Same payload in every marked position at once."""
    spots = list(MARK.finditer(template))
    for p in payload_sets[0]:
        yield -1, p, _render(template, spots, {j: p for j in range(len(spots))})


def pitchfork(template: str, payload_sets: list):
    """Position i iterates its own list; lists run in lockstep."""
    spots = list(MARK.finditer(template))
    n = max((len(ps) for ps in payload_sets), default=0)
    for idx in range(n):
        values = {j: (payload_sets[j][idx] if idx < len(payload_sets[j]) else
                      payload_sets[j][-1] if payload_sets[j] else "")
                  for j in range(len(spots))}
        first = values.get(0, "")
        yield 0, first, _render(template, spots, values)


def cluster_bomb(template: str, payload_sets: list):
    """Every combination of payloads across positions."""
    spots = list(MARK.finditer(template))
    lists = [ps or [""] for ps in payload_sets]
    for combo in itertools.product(*lists):
        values = {j: combo[j] for j in range(len(spots))}
        yield 0, " / ".join(combo), _render(template, spots, values)


GENERATORS = {
    "sniper": sniper,
    "ram": battering_ram,
    "pitchfork": pitchfork,
    "cluster_bomb": cluster_bomb,
}


def prepare_jobs(template: str, mode: str, payload_sets: list[list[str]],
                 processor: str = "none", prefix: str = "",
                 suffix: str = "") -> list:
    """Normalise payload input into (position, payload, rendered) triples.

    Payload processing happens BEFORE rendering, so the processed value
    is what lands in the request — no fragile string replacement afterwards.
    """
    if processor != "none" or prefix or suffix:
        payload_sets = [[process_payload(p, processor, prefix, suffix) for p in ps]
                        for ps in payload_sets]
    gen = GENERATORS.get(mode, sniper)
    return list(gen(template, payload_sets))


def _sig(r):
    #  field correct: include word count and the redirect target (path only).
    # A login brute-force hit often differs ONLY by Location (302 -> /bank vs
    # /login), with identical status+length, so (status,length) alone hid it.
    return (r["status"], r["length"], r.get("words", 0), r.get("location", ""))


def detect_anomalies(results: list) -> None:
    """Mark rows whose (status, length, words, redirect) differ from the most
    common response — the ones worth looking at."""
    done = [r for r in results if "status" in r]
    if len(done) < 3:
        return
    baseline = Counter(_sig(r) for r in done).most_common(1)[0][0]
    for r in results:
        r["anomaly"] = _sig(r) != baseline if "status" in r else False


async def run_attack(
    template: str,
    payload_sets: list[list[str]],
    scheme: str = "https",
    mode: str = "sniper",
    concurrency: int = 5,
    delay: float = 0.2,
    grep: str | None = None,
    on_result=None,
    cancel: asyncio.Event | None = None,
    processor: str = "none",
    prefix: str = "",
    suffix: str = "",
    cookie_header: str | None = None,
) -> list:
    """Run the attack; call on_result(res) as each result lands (streaming).

    `cookie_header` — when set, every request gets this Cookie header,
    used by the cookie-jar auto-attach so authenticated fuzzing works without
    pasting session tokens into the template.
    """
    jobs = prepare_jobs(template, mode, payload_sets, processor, prefix, suffix)
    sem = asyncio.Semaphore(max(1, concurrency))
    results: list = []
    client_kw = {"verify": False, "timeout": 30, "follow_redirects": False}
    grep_rx = None
    if grep:
        try:
            grep_rx = re.compile(grep)
        except re.error:
            grep_rx = None                      # fall back to substring search

    async with httpx.AsyncClient(**client_kw) as c:
        async def one(pos, payload, raw):
            if cancel is not None and cancel.is_set():
                return
            async with sem:
                if cancel is not None and cancel.is_set():
                    return
                method, url, headers, body = parse_raw(raw, scheme)
                if cookie_header:
                    headers["Cookie"] = cookie_header
                t0 = time.perf_counter()
                try:
                    r = await c.request(method, url, headers=headers,
                                        content=body.encode())
                    text = r.text
                    loc = r.headers.get("location", "")
                    if loc:
                        from urllib.parse import urlsplit
                        loc = urlsplit(loc).path or loc
                    res = {
                        "pos": pos, "payload": payload,
                        "status": r.status_code, "length": len(r.content),
                        "words": len(text.split()), "location": loc,
                        "ms": int((time.perf_counter() - t0) * 1000),
                        "match": bool((grep_rx.search(text) if grep_rx
                                       else grep and grep in text)),
                    }
                except Exception as e:
                    res = {"pos": pos, "payload": payload, "error": str(e)[:200]}
                results.append(res)
                if on_result:
                    try:
                        on_result(res)
                    except Exception:
                        pass
                await asyncio.sleep(delay)

        await asyncio.gather(*(one(*x) for x in jobs))
    detect_anomalies(results)
    return results
