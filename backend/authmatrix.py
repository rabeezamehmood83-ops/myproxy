"""
Authorization Matrix — replay ONE request through MANY identities.

The most-installed Burp extension ("Authorize"/"Authz") exists because Burp
never made access-control testing native. It is here:

  1. Define identities — just a name + the Cookie or Authorization header
     that makes the proxy speak AS that user (paste from your browser devtools).
  2. Pick any captured request (or paste raw), run the matrix.
  3. The original request is replayed unchanged as the BASELINE, then once per
     identity with that identity's credentials swapped in.
  4. Every response is diffed against the baseline: status, length delta and a
     body-similarity ratio. A materially different 200 under a DIFFERENT user
     is the shape of an IDOR/BOLA — the verdict column says so in plain words.

Everything runs locally; nothing is scored by heuristics you can't read.
"""
import asyncio
import difflib
import hashlib
import re
import time

import httpx

from .repeater import parse_raw, RequestParseError

MAX_IDENTITIES = 20
_SIM_SAME = 0.995          # bodies closer than this ratio count as "same page"


def apply_identity(raw: str, identity: dict) -> str:
    """Rewrite a raw request so it authenticates as `identity`.

    Identity fields:
      cookie   — replaces the whole Cookie header (or adds one)
      headers  — list of [name, value] pairs set/overridden after everything
                 else (e.g. Authorization: Bearer ...)
    """
    lines = raw.replace("\r\n", "\n").split("\n")
    out, seen_cookie = [], False
    for ln in lines:
        low = ln.lower()
        if low.startswith("cookie:"):
            seen_cookie = True
            if identity.get("cookie"):
                out.append(f"Cookie: {identity['cookie']}")
                continue
        if identity.get("headers") and ":" in ln:
            name = ln.split(":", 1)[0].strip()
            if any(h[0].lower() == name.lower() for h in identity["headers"]):
                continue                       # replaced below
        out.append(ln)
    if identity.get("cookie") and not seen_cookie:
        # insert after the last header line, before the blank line
        idx = next((i for i, l in enumerate(out) if not l.strip()), len(out))
        out.insert(idx, f"Cookie: {identity['cookie']}")
    # tolerate a malformed identity (e.g. headers sent as a string) instead
    # of raising deep in the attack loop (which surfaced as a 500)
    _hdrs = identity.get("headers") or []
    if isinstance(_hdrs, (list, tuple)):
        for pair in _hdrs:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                k, v = pair
                idx = next((i for i, l in enumerate(out) if not l.strip()), len(out))
                out.insert(idx, f"{k}: {v}")
    return "\n".join(out)


def assess(base: dict, ident: dict) -> dict:
    """Compare one identity response to the baseline response.

    Both dicts: {status:int, length:int, body:str} (error rows carry 'error').
    Returns {status_delta, length_delta, similarity, verdict, flag}.
    """
    if ident.get("error"):
        return {"status_delta": None, "length_delta": None, "similarity": None,
                "verdict": "ERROR", "flag": "neutral",
                "note": ident["error"][:160]}
    if base.get("error"):
        return {"status_delta": None, "length_delta": None, "similarity": None,
                "verdict": "BASE-ERROR", "flag": "neutral",
                "note": "baseline request itself failed — resolve it first"}
    sim = difflib.SequenceMatcher(None, base["body"], ident["body"]).ratio()
    status_delta = ident["status"] - base["status"]
    length_delta = ident["length"] - base["length"]
    if status_delta == 0 and abs(length_delta) < 8 and sim >= _SIM_SAME:
        verdict, flag = "SAME", "ok"
    elif status_delta == 0 and sim < 0.90:
        verdict = "BODY DIFFERS — same status, different content: classic IDOR/BOLA shape"
        flag = "hot"
    elif status_delta != 0 and ident["status"] in (200, 201) and base["status"] >= 400:
        verdict = "ACCESS GAINED — identity got data the baseline could not"
        flag = "hot"
    elif status_delta != 0:
        verdict = f"STATUS DIFFERS ({base['status']} → {ident['status']})"
        flag = "warn"
    else:
        verdict, flag = "MINOR DIFF", "warn"
    return {"status_delta": status_delta, "length_delta": length_delta,
            "similarity": round(sim, 4), "verdict": verdict, "flag": flag}


def _sentinel_body(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()[:8]


async def run_matrix(raw: str, scheme: str, identities: list,
                     base_cookie: str | None = None,
                     timeout: int = 20) -> dict:
    """Replay the request once as-is, then once per identity. Returns rows.

    `base_cookie` (cookie-jar auto-attach) fills the baseline's Cookie header
    when the template has none — the authenticated-vs-unauthenticated case is
    the matrix's most common use.
    """
    try:
        method, url, headers, body = parse_raw(raw, scheme)
    except RequestParseError as e:
        return {"error": f"bad request template: {e}", "rows": []}

    async with httpx.AsyncClient(verify=False, timeout=timeout,
                                 follow_redirects=False) as c:
        async def _send(r: str) -> dict:
            m2, u2, h2, b2 = parse_raw(r, scheme)
            try:
                t0 = time.perf_counter()
                resp = await c.request(m2, u2, headers=h2,
                                       content=b2.encode() if b2 else None)
                return {"status": resp.status_code, "length": len(resp.content),
                        "body": resp.text, "ms": int((time.perf_counter() - t0) * 1000)}
            except Exception as e:
                return {"error": str(e)[:200], "status": 0, "length": 0, "body": ""}

        async def _send_raw_with(r: str, extra: str | None) -> dict:
            if extra:
                r = _set_cookie_header(r, extra)
            return await _send(r)

        base_raw = raw
        base = await _send_raw_with(base_raw, base_cookie)

        async def one(ident: dict) -> dict:
            variant = apply_identity(raw, ident)
            resp = await _send(variant)
            row = {"identity": ident.get("name", "?"),
                   "status": resp.get("status"), "length": resp.get("length"),
                   "ms": resp.get("ms", 0),
                   **assess(base, resp)}
            row["body_preview"] = resp.get("body", "")[:4000]\
                if not resp.get("error") else ""
            return row

        rows = await asyncio.gather(*(one(i) for i in identities[:MAX_IDENTITIES]))
    return {"rows": list(rows),
            "base": {"status": base.get("status"), "length": base.get("length"),
                     "ms": base.get("ms", 0), "error": base.get("error")}}


def _set_cookie_header(raw: str, cookie: str) -> str:
    lines = raw.replace("\r\n", "\n").split("\n")
    out, done = [], False
    for ln in lines:
        if ln.lower().startswith("cookie:") and not done:
            out.append(f"Cookie: {cookie}")
            done = True
        else:
            out.append(ln)
    if not done:
        idx = next((i for i, l in enumerate(out) if not l.strip()), len(out))
        out.insert(idx, f"Cookie: {cookie}")
    return "\n".join(out)


def verdict_summary(rows: list) -> dict:
    hot = sum(1 for r in rows if r.get("flag") == "hot")
    warn = sum(1 for r in rows if r.get("flag") == "warn")
    same = sum(1 for r in rows if r.get("flag") == "ok")
    return {"hot": hot, "warn": warn, "same": same,
            "note": ("possible broken access control — inspect the hot rows"
                     if hot else "no material differences detected")}
