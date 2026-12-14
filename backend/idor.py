"""
IDOR auto-probe — find broken object-level authorization without a
spreadsheet of IDs.

The manual flow in every methodology: spot `?invoice_id=`, swap the number,
see if someone else's data comes back. Burp sells "BurpBuddy"-style
extensions for this; Authz matrices need you to hand-pick identities.
This automates the identifier half:

  1. **analyze** — pull every identifier-shaped parameter out of a request
     (query, JSON/form body, path segments): numeric ids, UUIDs, emails,
     names like `*id`, `*_id`, `uid`, `order`, `doc`...
  2. **harvest** — the killer half: mine the SAME parameter name across
     captured History for *other real values* (the ids your app actually
     issued). Swapping in a genuinely-issued id is what turns 404 guesses
     into proof.
  3. **variants** — ±1/±2/0/1/99999 for numerics; nil/all-F/…001 for
     UUIDs; admin/root/test for words; plus harvested values.
  4. **probe** — replay the request with each variant (optionally also AS
     each Auth-Matrix identity), diff every response against the baseline:
     status change, body similarity, data-shape verdicts in plain words.

Hot rows land in Issues (and therefore SARIF + webhooks) when you run it
from the UI/CLI with persistence enabled.

Authorised targets only — this module SENDS requests.
"""
import asyncio
import json
import re
import time
from urllib.parse import parse_qsl, urlsplit

import httpx

from . import db
from .repeater import parse_raw, RequestParseError

MAX_VARIANTS = 25
MAX_HARVEST = 20
_TIMEOUT = 15.0

# --- identifier-shaped names -------------------------------------------------
_ID_NAME = re.compile(
    r"(^|[^a-z])"
    r"(id|ids|uid|uuid|guid|gid|pid|cid|sid|aid|rid|tid|mid|fid|"
    r"user|username|user_id|userid|account|acct|customer|cust|member|"
    r"order|order_id|orderid|invoice|profile|doc|document|file|item|"
    r"record|ref|reference|emp|employee|patient|student|msg|message|"
    r"post|comment|ticket|payment|txn|transaction|card|wallet|key)"
    r"([^a-z]|$)", re.I)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_NUM_RE = re.compile(r"^\d{1,18}$")
_WORDLIST = ["admin", "root", "test", "administrator", "me", "self", "1"]


def _kind(value: str) -> str:
    if _UUID_RE.match(value or ""):
        return "uuid"
    if _NUM_RE.match(value or ""):
        return "numeric"
    return "word"


# ------------------------------------------------------------------ analyze
def analyze(url: str, body: str = "", content_type: str = "") -> dict:
    """Find identifier-shaped parameters. No network. No mutation."""
    out = {"query": [], "body": [], "path": []}
    try:
        u = urlsplit(url or "")
    except ValueError:
        u = urlsplit("")
    for name, value in parse_qsl(u.query or "", keep_blank_values=True):
        if _ID_NAME.search(name) and value:
            out["query"].append({"name": name, "value": value[:200],
                                 "kind": _kind(value)})
    # body: JSON object (top-level scalars) or form-urlencoded
    if body and "json" in (content_type or "").lower():
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(v, (str, int)) and _ID_NAME.search(str(k)):
                        out["body"].append({"name": str(k), "value": str(v)[:200],
                                            "kind": _kind(str(v))})
        except ValueError:
            pass
    elif body and "=" in body:
        for name, value in parse_qsl(body, keep_blank_values=True):
            if _ID_NAME.search(name) and value:
                out["body"].append({"name": name, "value": value[:200],
                                    "kind": _kind(value)})
    # path: numeric or UUID segments (skip the first empty)
    segs = (u.path or "").split("/")
    for i, seg in enumerate(segs):
        if seg and (_NUM_RE.match(seg) or _UUID_RE.match(seg)):
            out["path"].append({"index": i, "value": seg[:200],
                                "kind": _kind(seg)})
    return out


# ------------------------------------------------------------------ harvest
def harvest(param: str, exclude_value: str = "") -> list[str]:
    """Mine History for other REAL values of the same parameter.

    Works over query strings, JSON bodies and form bodies of every stored
    flow — the ids the app itself issued to somebody.
    """
    values: list[str] = []
    seen: set[str] = set()
    db_conn = db.connect()
    rows = db_conn.execute(
        "SELECT url, req_body, mime FROM history ORDER BY id DESC LIMIT 3000"
    ).fetchall()
    for r in rows:
        url = r["url"] or ""
        try:
            q = urlsplit(url).query
        except ValueError:
            q = ""
        candidates = list(parse_qsl(q, keep_blank_values=True))
        body = r["req_body"] or b""
        try:
            body_s = body.decode("utf-8", "replace")
        except Exception:
            body_s = ""
        mime = (r["mime"] or "").lower()
        if "json" in mime or body_s.lstrip().startswith("{"):
            try:
                data = json.loads(body_s)
                if isinstance(data, dict):
                    candidates += [(str(k), str(v)) for k, v in data.items()
                                   if isinstance(v, (str, int))]
            except ValueError:
                pass
        elif body_s:
            candidates += parse_qsl(body_s, keep_blank_values=True)
        for name, value in candidates:
            if name != param or not value:
                continue
            if value == exclude_value or value in seen:
                continue
            seen.add(value)
            values.append(value[:200])
            if len(values) >= MAX_HARVEST:
                return values
    return values


# ----------------------------------------------------------------- variants
def variants_for(value: str, kind: str,
                 harvested: list[str] | None = None) -> list[dict]:
    """Candidate replacement values with their origin label."""
    out: list[dict] = []
    seen: set[str] = {value}

    def add(v: str, origin: str):
        if v and v not in seen and len(out) < MAX_VARIANTS:
            seen.add(v)
            out.append({"value": v[:200], "origin": origin})

    if kind == "numeric":
        try:
            n = int(value)
            for delta, label in ((1, "+1"), (-1, "-1"), (2, "+2"), (-2, "-2"),
                                 (10, "+10")):
                add(str(n + delta), label)
            add("0", "zero")
            add("1", "first-id")
            add("999999", "high-id")
        except ValueError:
            pass
    elif kind == "uuid":
        add("00000000-0000-0000-0000-000000000000", "nil-uuid")
        add("00000000-0000-0000-0000-000000000001", "one-uuid")
        add("ffffffff-ffff-ffff-ffff-ffffffffffff", "max-uuid")
    else:
        for w in _WORDLIST:
            add(w, "wordlist")
    for v in harvested or []:
        add(v, "harvested")
    return out


# ----------------------------------------------------------------- mutation
def _set_query(url: str, name: str, value: str) -> str:
    try:
        u = urlsplit(url)
    except ValueError:
        return url
    pairs = [(n, v) for n, v in parse_qsl(u.query, keep_blank_values=True)
             if n != name]
    pairs.append((name, value))
    q = "&".join(f"{n}={v}" for n, v in pairs)
    return urlsplit(url)._replace(query=q).geturl()


def _set_body_param(body: str, content_type: str, name: str, value: str,
                    url: str = "") -> str:
    if "json" in (content_type or "").lower() or\
            body.lstrip().startswith("{"):
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                data[name] = value
                return json.dumps(data)
        except ValueError:
            pass
        return body
    if "=" in body or not body:
        pairs = [(n, v) for n, v in parse_qsl(body, keep_blank_values=True)
                 if n != name]
        pairs.append((name, value))
        return "&".join(f"{n}={v}" for n, v in pairs)
    return body


def _set_path_segment(url: str, index: int, value: str) -> str:
    try:
        u = urlsplit(url)
    except ValueError:
        return url
    segs = u.path.split("/")
    if 0 <= index < len(segs):
        segs[index] = value
    return urlsplit(url)._replace(path="/".join(segs)).geturl()


# -------------------------------------------------------------------- probe
async def probe(raw: str, scheme: str = "https", param: str = "",
                location: str = "query", values: list[dict] | None = None,
                identities: list[dict] | None = None,
                use_jar: bool = False, concurrency: int = 5,
                timeout: float = _TIMEOUT,
                transport=None) -> dict:
    """Run the IDOR probe. Returns {base, rows, summary, findings}.

    `values` is the output of variants_for(): [{value, origin}]. When
    identities are given (Auth-Matrix format) every value is replayed as
    every identity too — swap-the-id AND swap-the-user in one pass.
    `transport` (httpx.MockTransport) is for tests only.
    """
    try:
        method, url, headers, body = parse_raw(raw, scheme)
    except RequestParseError as e:
        return {"error": f"bad request template: {e}", "rows": []}
    if location not in ("query", "body", "path"):
        return {"error": f"location must be query|body|path, got {location!r}",
                "rows": []}
    headers = {str(k): str(v) for k, v in (headers or {}).items()}

    cookie_jar = ""
    if use_jar:
        try:
            u = urlsplit(url)
            host = u.hostname or ""
            existing = next((v for k, v in headers.items()
                             if k.lower() == "cookie"), "")
            cookie_jar = db.cookie_header_for(host, existing) or ""
        except ValueError:
            pass

    client_kw = {"verify": False, "timeout": timeout,
                 "follow_redirects": False}
    if transport is not None:
        client_kw["transport"] = transport
    async with httpx.AsyncClient(**client_kw) as c:
        sem = asyncio.Semaphore(max(1, min(concurrency, 10)))

        async def send(m: str, u: str, hdrs: list[tuple[str, str]],
                       b: str | None) -> dict:
            async with sem:
                try:
                    t0 = time.perf_counter()
                    resp = await c.request(
                        m, u, headers=hdrs,
                        content=b.encode() if b else None)
                    return {"status": resp.status_code,
                            "length": len(resp.content),
                            "body": resp.text, "ms": int(
                                (time.perf_counter() - t0) * 1000)}
                except Exception as e:
                    return {"error": str(e)[:200], "status": 0,
                            "length": 0, "body": ""}

        base_headers = dict(headers)
        if cookie_jar:
            base_headers = {k: v for k, v in base_headers.items()
                            if k.lower() != "cookie"}
            base_headers["Cookie"] = cookie_jar
        base = await send(method, url, base_headers, body or None)

        # path probing needs the segment index — caller passes it via
        # `param` as "index:N" for path location.
        path_index = -1
        if location == "path" and param.startswith("index:"):
            try:
                path_index = int(param.split(":", 1)[1])
            except ValueError:
                pass

        def _ctype(hs: dict) -> str:
            return next((v for k, v in hs.items()
                         if k.lower() == "content-type"), "")

        def variant_request(value: str):
            if location == "query":
                return _set_query(url, param, value), body
            if location == "path":
                return _set_path_segment(url, path_index, value), body
            return url, _set_body_param(body, _ctype(headers), param,
                                        value)

        async def one(value: str, origin: str, ident: dict | None) -> dict:
            vurl, vbody = variant_request(value)
            hdrs = dict(headers)
            if cookie_jar:
                hdrs = {k: v for k, v in hdrs.items()
                        if k.lower() != "cookie"}
                hdrs["Cookie"] = cookie_jar
            if ident:
                raw_v = _to_raw(method, vurl, list(hdrs.items()), vbody)
                raw_v = _apply_identity(raw_v, ident)
                try:
                    m2, u2, h2, b2 = parse_raw(raw_v, scheme)
                    hdrs = {str(k): str(v) for k, v in h2.items()}
                    vurl, vbody = u2, b2
                except RequestParseError:
                    pass
            resp = await send(method, vurl, hdrs, vbody or None)
            row = {"value": value[:120], "origin": origin,
                   "identity": (ident or {}).get("name", "as-sent"),
                   "status": resp.get("status"), "length": resp.get("length"),
                   "ms": resp.get("ms", 0),
                   **_assess(base, resp)}
            return row

        tasks = []
        for v in (values or [])[:MAX_VARIANTS]:
            if not identities:
                tasks.append(one(v["value"], v.get("origin", "?"), None))
            else:
                for ident in identities[:10]:
                    tasks.append(one(v["value"], v.get("origin", "?"), ident))
        rows = list(await asyncio.gather(*tasks))

    findings = _findings(param, location, base, rows)
    return {"base": {"status": base.get("status"),
                     "length": base.get("length"),
                     "ms": base.get("ms", 0), "error": base.get("error"),
                     "url": url[:300]},
            "param": param, "location": location, "rows": rows,
            "summary": _summary(rows), "findings": findings}


def _to_raw(method: str, url: str, hdrs: list[tuple[str, str]],
            body: str) -> str:
    try:
        u = urlsplit(url)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
    except ValueError:
        path = "/"
    lines = [f"{method} {path} HTTP/1.1"]
    lines += [f"{k}: {v}" for k, v in hdrs]
    return "\n".join(lines) + "\n\n" + (body or "")


def _apply_identity(raw: str, identity: dict) -> str:
    """Local copy of authmatrix.apply_identity (avoids the import cycle)."""
    from .authmatrix import apply_identity
    return apply_identity(raw, identity)


# ------------------------------------------------------------------ verdict
_SIM_SAME = 0.995


def _assess(base: dict, resp: dict) -> dict:
    if resp.get("error"):
        return {"similarity": None, "verdict": "ERROR", "flag": "neutral",
                "note": resp["error"][:120]}
    if base.get("error"):
        return {"similarity": None, "verdict": "BASE-ERROR",
                "flag": "neutral", "note": "baseline failed — resolve it first"}
    import difflib
    sim = difflib.SequenceMatcher(None, base["body"], resp["body"]).ratio()
    st, bs = resp["status"], base["status"]
    ld = resp["length"] - base["length"]
    if st == bs and abs(ld) < 8 and sim >= _SIM_SAME:
        return {"similarity": round(sim, 4), "verdict":
                "IDENTICAL — response does not depend on this value",
                "flag": "warn"}
    if st in (200, 201) and bs >= 400:
        return {"similarity": round(sim, 4), "verdict":
                "ACCESS GAINED — another identity's 401/403/404 became 200",
                "flag": "hot"}
    if st in (200, 201) and bs in (200, 201) and sim < 0.90:
        return {"similarity": round(sim, 4), "verdict":
                "DATA DIFFERS — different object returned for a foreign id",
                "flag": "hot"}
    if st in (401, 403):
        return {"similarity": round(sim, 4), "verdict":
                "ENFORCED — foreign value rejected", "flag": "ok"}
    if st == 404:
        return {"similarity": round(sim, 4), "verdict": "NOT FOUND",
                "flag": "neutral"}
    if st >= 500:
        return {"similarity": round(sim, 4), "verdict":
                "SERVER ERROR — value reached the backend unsanitised",
                "flag": "warn"}
    return {"similarity": round(sim, 4),
            "verdict": f"STATUS {bs} → {st}", "flag":
            "warn" if st != bs else "ok"}


def _summary(rows: list) -> dict:
    counts = {"hot": 0, "warn": 0, "ok": 0, "neutral": 0}
    for r in rows:
        counts[r["flag"]] = counts.get(r["flag"], 0) + 1
    note = ("possible broken object-level authorization — inspect the hot "
            "rows" if counts["hot"] else
            "parameter appears access-controlled or unused")
    return {**counts, "total": len(rows), "note": note}


def _findings(param: str, location: str, base: dict, rows: list) -> list:
    """Issue dicts for hot rows (dedup by verdict+origin)."""
    hot = [r for r in rows if r.get("flag") == "hot"]
    out, seen = [], set()
    for r in hot:
        key = (r["verdict"].split(" — ")[0], r["identity"])
        if key in seen:
            continue
        seen.add(key)
        where = f"{location} param `{param}`"
        out.append({
            "severity": "High",
            "title": f"IDOR probe: {where} returned another object's data",
            "detail": (
                f"Value '{r['value']}' (origin: {r['origin']}, identity: "
                f"{r['identity']}) — {r['verdict']}. Baseline status "
                f"{base.get('status')} / {base.get('length')}B → variant "
                f"{r['status']} / {r['length']}B (similarity "
                f"{r['similarity']}). Confirm the data really belongs to "
                f"another user before reporting.")})
    return out
