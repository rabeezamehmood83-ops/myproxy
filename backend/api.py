"""
REST + WebSocket API the UI talks to.

Security model (no wildcard CORS, strict origin checks, so no web page
you visit can drive the tool):
  * Host header allowlist          → kills DNS-rebinding attacks
  * Origin header allowlist        → kills drive-by CSRF from browser tabs
  * Same-origin only (no CORS)     → the console is served from this origin
  * Optional shared token          → set MYPROXY_TOKEN for paranoid mode
  * Rate limiting                  → 429 on request floods
  * CSP + nosniff headers          → defence-in-depth for the console
  * Binds to 127.0.0.1 only        → never 0.0.0.0

Handlers that touch live flows are `async def` so they run on the same
asyncio event loop as mitmproxy. All SQL is parameterised.
"""
import asyncio
import hashlib
import hmac as _hmac
import httpx
import json
import logging
import math
import os
import re
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import db, scope, decoder, comparer, repeater, intruder, jwtutil,\
    exporter, report, active, oob, retest, authmatrix, aiclient, graphqlx,\
    race, wsfuzz, sarif, checks, nuclei, macro, smuggle, tlsfp,\
    harimport, apispec, idor, hooks, ledger, telos, harm,\
    vault, docket, scoreboard, missions, grants, safe, export_ci,\
    mcp, semantic, streamscan, storedxss, retention, quic

hooks.install()          # webhooks listen to the issue event bus from here on


#  Evidence Era: every finding — passive scan, active scan, IDOR probes,
# OOB auto-issues, drop-in checks — automatically enters the docket with a
# signed interaction record behind it. Riding the issue event bus means no
# finding source can be forgotten, and a broken evidence layer can never
# break traffic storage (the listener swallows its own errors).
def _evidence_listener(history_id: int, issues: list):
    try:
        row = db.connect().execute(
            "SELECT id, method, host, path, status, length, ts, req_headers, "
            "req_body, resp_body FROM history WHERE id = ?",
            (history_id,)).fetchone()
        if row is None:
            return
        vault.record("interaction", vault.interaction_digest(row))
        for i in issues:
            docket.ensure_entry(i.get("severity", "Info"),
                                i.get("title", ""), row["host"])
    except Exception:
        pass


db.add_issue_listener(_evidence_listener)

# the route map itself is attack intel —
# any local process could enumerate all 128 routes from /openapi.json and
# /docs without a token. The console ships its own JS; the spec is dead
# weight, so docs are OFF.
from . import __version__ as _MPX_VERSION  # noqa: E402 — single source of truth

app = FastAPI(title="myproxy API", version=_MPX_VERSION, docs_url=None,
              redoc_url=None, openapi_url=None)


# pydantic DOES reject NaN — but FastAPI's
# own 422 handler then embeds the offending value (`input: nan`) in the
# error body, and the strict JSON encoder crashes on it: the refusal
# itself died as an unhandled 500 (live, D1). Sanitize non-finite floats
# out of validation-error bodies; every endpoint inherits the correction.
def _strip_nonfinite(obj):
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return None
    if isinstance(obj, dict):
        return {k: _strip_nonfinite(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_strip_nonfinite(v) for v in obj]
    return obj


@app.exception_handler(RequestValidationError)
async def _safe_validation_handler(request, exc):
    clean = _strip_nonfinite(exc.errors())
    body = json.loads(json.dumps(clean, allow_nan=False, default=str))
    return JSONResponse(status_code=422,
                        content={"detail": body})


CORE = None


def attach_core(core):
    global CORE
    CORE = core


def _core():
    if CORE is None:
        raise HTTPException(503, "proxy engine not running (CORE not attached)")
    return CORE


# --------------------------------------------------------------- security
# The UI/API is normally on :8000, but MYPROXY_API_PORT can move it (docs and
# the port-conflict error both suggest doing so) — the host allowlist MUST
# follow the configured port or every request 403s (found by the fresh-install
# zip test, not by unit tests: they always hit TestClient's default host).
_API_PORT = os.environ.get("MYPROXY_API_PORT", "8000")
TRUSTED_HOSTS = {h.strip() for h in os.environ.get(
    "MYPROXY_TRUSTED_HOSTS", "").split(",") if h.strip()} | {
        f"127.0.0.1:{_API_PORT}", f"localhost:{_API_PORT}",
        "127.0.0.1", "localhost"}
TRUSTED_ORIGINS = {f"http://127.0.0.1:{_API_PORT}",
                   f"http://localhost:{_API_PORT}"}
# --- API token -----------------
# Default: AUTO — a per-install token is generated once, stored next to the
# database (mode 0600) and printed at startup. The console gets it injected
# into the served HTML, so the UI keeps working; drive-by web pages, other
# browser tabs and scripts that cannot read the console HTML are locked out.
# Escape hatch: MYPROXY_TOKEN="" / off / none / disabled / 0 turns the token
# OFF (dev/tests) — the startup banner then says so, loudly.
TOKEN_OFF_VALUES = {"", "0", "off", "none", "disabled"}


def _auto_token() -> str:
    """Load (or create) the per-install API token from <db dir>/.token."""
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(db.DB_PATH)),
                            ".token")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                tok = f.read().strip()
            if tok:
                return tok
        tok = secrets.token_urlsafe(24)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(tok)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return tok
    except OSError:
        return secrets.token_urlsafe(24)     # ephemeral fallback


_raw_token = os.environ.get("MYPROXY_TOKEN")
TOKEN_MODE = "off"                           # off | auto | fixed
if _raw_token is None:
    API_TOKEN = _auto_token()
    TOKEN_MODE = "auto"
elif _raw_token.strip().lower() in TOKEN_OFF_VALUES:
    API_TOKEN = ""
else:
    API_TOKEN = _raw_token.strip()
    TOKEN_MODE = "fixed"


def token_status() -> dict:
    return {"mode": TOKEN_MODE, "enabled": bool(API_TOKEN)}
RL_LIMIT = int(os.environ.get("MYPROXY_RL_LIMIT", "600"))
RL_WINDOW = float(os.environ.get("MYPROXY_RL_WINDOW", "30"))
RL_BUCKETS: dict[str, deque] = defaultdict(deque)
# NO route bounded the request body — a local
# process could stream gigabytes into /api/har/import and OOM the whole tool
# (proxy + API + evidence share one process). 114 MB in the lab grew RSS by
# 52 MB and parsed happily; the cap below returns 413 instead.
MAX_BODY_MB = int(os.environ.get("MYPROXY_MAX_BODY_MB", "64"))
MAX_BODY = MAX_BODY_MB * 1024 * 1024


@app.middleware("http")
async def security_middleware(request, call_next):
    host = request.headers.get("host", "")
    origin = request.headers.get("origin", "")
    # DNS-rebinding defence: the Host header must be one of ours.
    if host not in TRUSTED_HOSTS:
        return PlainTextResponse("forbidden host", status_code=403)
    # CSRF defence: browsers always attach Origin on cross-site requests.
    if origin and origin not in TRUSTED_ORIGINS:
        return PlainTextResponse("forbidden origin", status_code=403)
    # body size cap — refuse BEFORE reading, cheap and first.
    _cl = request.headers.get("content-length", "")
    if _cl.isdigit() and int(_cl) > MAX_BODY:
        return PlainTextResponse(
            f"request body too large (>{MAX_BODY_MB} MB) — cap via "
            "MYPROXY_MAX_BODY_MB", status_code=413)
    # the cap above only sees Content-Length.
    # A CHUNKED request has no Content-Length header at all —  shipped
    # 70 MB past the cap and parsed it (status 200, live-proven). Bounded
    # read: stream the chunked body up to the cap; over the cap → 413
    # without ever handing it to the route; under it → replay the buffered
    # bytes so the handler still gets its body.
    if "chunked" in (request.headers.get("transfer-encoding") or "").lower():
        _total, _chunks = 0, []
        async for _chunk in request.stream():
            _total += len(_chunk)
            if _total > MAX_BODY:
                return PlainTextResponse(
                    f"request body too large (>{MAX_BODY_MB} MB, chunked) — "
                    "cap via MYPROXY_MAX_BODY_MB", status_code=413)
            _chunks.append(_chunk)
        _buf = {"i": 0}

        async def _receive():
            # Feed the buffered chunks back to the route, one ASGI message
            # per chunk; more_body stays True until the LAST chunk so
            # Starlette's request.body()/request.json() reassembles all of it.
            _i = _buf["i"]
            if _i < len(_chunks):
                _buf["i"] = _i + 1
                return {"type": "http.request", "body": _chunks[_i],
                        "more_body": _i + 1 < len(_chunks)}
            return {"type": "http.disconnect"}

        request._receive = _receive
    # Shared token.
    if API_TOKEN and request.url.path.startswith("/api/"):
        got = request.headers.get("x-myproxy-token") or ""
        if not _hmac.compare_digest(got, API_TOKEN):
            got_q = request.query_params.get("token") or ""
            if not _hmac.compare_digest(got_q, API_TOKEN):
                return PlainTextResponse("invalid token", status_code=401)
    # Rate limiting (per client IP, sliding window).
    client = request.client.host if request.client else "?"
    now = time.monotonic()
    bucket = RL_BUCKETS[client]
    while bucket and bucket[0] < now - RL_WINDOW:
        bucket.popleft()
    if len(bucket) >= RL_LIMIT:
        return PlainTextResponse("rate limit exceeded", status_code=429)
    bucket.append(now)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    # Some responses (the sandboxed HTML report) carry their own stricter CSP —
    # never downgrade it.
    if "content-security-policy" not in response.headers:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; font-src 'self'; frame-ancestors 'none'")
    return response


# ---------------------------------------------------------------- History
SORT_COLS = {"id": "id", "method": "method", "host": "host", "status": "status",
             "length": "length", "duration_ms": "duration_ms", "mime": "mime",
             "path": "path", "ts": "ts"}


@app.get("/api/history")
async def history(q: str = "", body: str = "", host: str = "",
                  band: str = "", status: str = "", highlight: str = "",
                  limit: int = 200, offset: int = 0, dedupe: str = "",
                  sort: str = "id", direction: str = "desc"):
    # bool-ish query params arrive as "1", "true" or EMPTY STRINGS depending on
    # the client — empty string must not be a validation error.
    body = body.lower() in ("1", "true", "yes")
    dedupe = dedupe.lower() in ("1", "true", "yes")
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    where, args = ["1=1"], []
    if q:
        ids = db.search_history(q, body_search=body)
        if not ids:
            return {"rows": [], "total": 0}
        where.append(f"id IN ({','.join('?' * len(ids))})")
        args += ids
    if host:
        where.append("host = ?"); args.append(host)
    if band in ("2", "3", "4", "5"):
        #  bug: the UI sent an empty string for a band filter and got a 422.
        where.append("status LIKE ?"); args.append(f"{band}%")
    elif band == "err":
        where.append("status = 0")
    elif status:
        if not str(status).isdigit():
            raise HTTPException(400, "status must be numeric")
        where.append("status = ?"); args.append(int(status))
    if highlight:
        where.append("highlight = ?"); args.append(highlight)
    w = " AND ".join(where)
    d = connect_db()
    total = d.execute(f"SELECT COUNT(*) FROM history WHERE {w}", args).fetchone()[0]
    col = SORT_COLS.get(sort, "id")
    dirn = "ASC" if str(direction).lower() == "asc" else "DESC"
    #  ( field finding F2): the list view exposed only the bare
    # path (query stripped at insert time), so query strings were invisible
    # in the console and in API consumers — the full URL was sealed at rest
    # but never surfaced. Unseal it per row (AES-GCM, small strings) so the
    # console shows what the raw request head already preserved.
    sql = f"SELECT id, ts, method, host, path, url, status, mime, length, duration_ms, " \
          f"highlight, notes, error FROM history WHERE {w} " \
          f"ORDER BY {col} {dirn}, id DESC LIMIT ? OFFSET ?"
    rows = d.execute(sql, args + [limit, offset]).fetchall()
    from . import seal as _seal_ui
    out = []
    for r in rows:
        row = dict(r)
        try:
            _u = _seal_ui.unseal(row.get("url"))
            if isinstance(_u, (bytes, bytearray)):
                _u = _u.decode("utf-8", "replace")
            row["url"] = _u or None
        except Exception:
            row["url"] = None
        out.append(row)
    if dedupe:  # keep the newest row per (method, host, path)
        seen, ded = set(), []
        for r in out:
            k = (r["method"], r["host"], r["path"])
            if k not in seen:
                seen.add(k)
                ded.append(r)
        out = ded
    return {"rows": out, "total": total}


def connect_db():
    return db.connect()


@app.get("/api/history/{hid}")
async def history_item(hid: int):
    r = connect_db().execute(
        "SELECT url, req_headers, req_body, resp_headers, resp_body, status, "
        "notes, highlight, tags FROM history WHERE id = ?", (hid,)).fetchone()
    if not r:
        raise HTTPException(404, "not found")
    dec = lambda b: (b or b"").decode("utf-8", "replace")
    import json as _json
    try:
        tags = _json.loads(r["tags"] or "{}")
    except (ValueError, TypeError):
        tags = {}
    return {
        "url": r["url"], "status": r["status"],
        "req_headers": r["req_headers"], "req_body": dec(r["req_body"]),
        "resp_headers": r["resp_headers"], "resp_body": dec(r["resp_body"]),
        "notes": r["notes"] or "", "highlight": r["highlight"] or "",
        "tags": tags,
    }


class NotesEdit(BaseModel):
    notes: str | None = None
    highlight: str | None = Field(None,
                                  pattern="^(|red|orange|yellow|green|blue|purple)$")


@app.get("/api/tlsfp")
async def tlsfp_list():
    """Live JA4 client fingerprints seen on the proxy — who is
    talking: browsers, scanners, scripts each have a distinct JA4."""
    core = _core()
    import time as _t
    out = []
    for fp, meta in getattr(core, "client_ja4_seen", {}).items():
        d = tlsfp.explain(fp)
        d.update({"ja4": fp, "count": meta["count"],
                  "last_seen": meta["ts"],
                  "age_s": round(_t.time() - meta["ts"]) if meta["ts"] else None,
                  "sample_sni": meta.get("sni", "")})
        out.append(d)
    out.sort(key=lambda d: -(d["count"]))
    return {"fingerprints": out,
            "impersonation_available": _curl_cffi_available()}


def _curl_cffi_available() -> bool:
    try:
        import curl_cffi  # noqa: F401
        return True
    except ImportError:
        return False


@app.patch("/api/history/{hid}")
async def history_annotate(hid: int, e: NotesEdit):
    sets, args = [], []
    if e.notes is not None:
        sets.append("notes=?"); args.append(e.notes)
    if e.highlight is not None:
        sets.append("highlight=?"); args.append(e.highlight)
    if not sets:
        return {"ok": True}
    args.append(hid)
    connect_db().execute(f"UPDATE history SET {', '.join(sets)} WHERE id=?", args)
    connect_db().commit()
    return {"ok": True}


@app.delete("/api/history/{hid}")
async def history_delete(hid: int):
    d = connect_db()
    d.execute("DELETE FROM history WHERE id=?", (hid,))
    d.execute("DELETE FROM issues WHERE history_id=?", (hid,))
    try:
        d.execute("INSERT INTO fts(fts, rowid) VALUES('delete', ?)", (hid,))
    except Exception:
        pass
    d.commit()
    return {"ok": True}


class BulkDelete(BaseModel):
    ids: list[int]


@app.post("/api/history/delete")
async def history_delete_bulk(e: BulkDelete):
    """Bulk delete — the checkbox multi-select needs this."""
    ids = [i for i in e.ids if isinstance(i, int)][:10000]
    if not ids:
        return {"ok": True, "deleted": 0}
    d = connect_db()
    ph = ",".join("?" * len(ids))
    with db._LOCK:
        d.execute(f"DELETE FROM history WHERE id IN ({ph})", ids)
        d.execute(f"DELETE FROM issues WHERE history_id IN ({ph})", ids)
        try:
            d.executemany("INSERT INTO fts(fts, rowid) VALUES('delete', ?)",
                          [(i,) for i in ids])
        except Exception:
            pass
        d.commit()
    return {"ok": True, "deleted": len(ids)}


@app.get("/api/history/{hid}/export")
async def history_export(hid: int, format: str = "curl"):
    fn = exporter.FORMATS.get(format)
    if not fn:
        raise HTTPException(400, f"format must be one of {list(exporter.FORMATS)}")
    r = connect_db().execute(
        "SELECT url, req_headers, req_body FROM history WHERE id=?", (hid,)).fetchone()
    if not r:
        raise HTTPException(404, "not found")
    body = (r["req_body"] or b"").decode("utf-8", "replace")
    return {"text": fn(exporter.method_of(r["req_headers"]), r["url"],
                       r["req_headers"], body)}


@app.get("/api/history/{hid}/response_body")
async def history_response_body(hid: int):
    """Download the decoded response body — one click instead of copy-paste."""
    r = connect_db().execute(
        "SELECT mime, resp_body FROM history WHERE id=?", (hid,)).fetchone()
    if not r:
        raise HTTPException(404, "not found")
    ext = (r["mime"] or "").split("/")[-1].split("+")[0][:8] or "bin"
    if not re_fullmatch_ext(ext):
        ext = "bin"
    return PlainTextResponse(
        (r["resp_body"] or b"").decode("utf-8", "replace"),
        media_type=r["mime"] or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="flow{hid}.{ext}"'})


def re_fullmatch_ext(ext: str) -> bool:
    import re as _re
    return bool(_re.fullmatch(r"[A-Za-z0-9]{1,8}", ext))


def _csv_cell(v):
    """neutralize Excel/DDE formula triggers
    in attacker-influenced CSV cells (=cmd|' /C calc'!A0 landed verbatim in
    the intruder export in the lab)."""
    return exporter.csv_safe(v)


@app.get("/api/history.har")
async def history_har(ids: str = ""):
    """Export the session (or selected ids) as HAR 1.2."""
    d = connect_db()
    if ids.strip():
        try:
            idl = [int(x) for x in ids.split(",") if x.strip().isdigit()][:10000]
        except ValueError:
            raise HTTPException(400, "ids must be comma-separated integers")
        if not idl:
            raise HTTPException(400, "no valid ids")
        ph = ",".join("?" * len(idl))
        rows = d.execute(f"SELECT * FROM history WHERE id IN ({ph})", idl).fetchall()
    else:
        rows = d.execute("SELECT * FROM history ORDER BY ts LIMIT 5000").fetchall()
    har = exporter.to_har([dict(r) for r in rows])
    return har


@app.get("/api/history.csv")
async def history_csv(ids: str = ""):
    d = connect_db()
    if ids.strip():
        idl = [int(x) for x in ids.split(",") if x.strip().isdigit()][:10000]
        if not idl:
            raise HTTPException(400, "no valid ids")
        ph = ",".join("?" * len(idl))
        rows = d.execute(f"SELECT * FROM history WHERE id IN ({ph})", idl).fetchall()
    else:
        rows = d.execute("SELECT * FROM history ORDER BY ts LIMIT 50000").fetchall()
    csv_text = exporter.to_csv([dict(r) for r in rows])
    return PlainTextResponse(csv_text, media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition":
                                      'attachment; filename="myproxy-history.csv"'})


@app.post("/api/clear")
async def clear():
    db.clear()
    return {"ok": True}


# ----------------------------------------------------------------- Scope
class ScopeRules(BaseModel):
    include: list[str] = []
    exclude: list[str] = []


class ScopeHost(BaseModel):
    host: str
    exclude: bool = False


@app.post("/api/scope/add-host")
async def scope_add_host(h: ScopeHost):
    """One-click scope add from any history row."""
    try:
        rules = scope.add_host(h.host, h.exclude)
    except scope.ScopeError as e:
        raise HTTPException(400, str(e))
    return rules


@app.post("/api/scope")
async def set_scope(rules: ScopeRules):
    try:
        scope.set_rules(rules.include, rules.exclude)   # bad regex → ScopeError
    except scope.ScopeError as e:
        raise HTTPException(400, str(e))
    return {"include": rules.include, "exclude": rules.exclude}


@app.get("/api/scope")
async def get_scope():
    raw = db.get_setting("scope", '{"include":[],"exclude":[]}')
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"include": [], "exclude": []}


# ---------------------------------------------------------------- Settings
@app.get("/api/settings")
async def get_settings():
    c = _core()
    return {
        "intercept": {"on": c.intercept_on, "responses": c.intercept_responses,
                      "url_regex": db.get_setting("intercept_url_regex", "")},
        "ws_intercept": {"on": c.ws_intercept_on, "dirs": c.ws_intercept_dirs,
                         "held": len(c.pending_ws)},
        "mnr": c.mnr_rules,
        "tls_passthrough": json.loads(db.get_setting("tls_passthrough", "[]")),
        "tls_insecure": json.loads(db.get_setting("tls_insecure", "[]")),
        "scope": await get_scope(),
    }


# ---------------------------------------------------------------- Intercept
class Edit(BaseModel):
    method: str
    url: str
    headers: list            # list of [k, v] pairs — duplicates preserved
    body: str = ""
    # intercept RESPONSES can now be edited too ( could hold them but
    # offered no editor — you could only watch your own trap).
    resp_status: int | None = None
    resp_headers: list | None = None
    resp_body: str | None = None


@app.post("/api/intercept/toggle")
async def intercept_toggle(on: bool, responses: bool = False):
    c = _core()
    c.intercept_on = on
    c.intercept_responses = responses
    db.set_setting("intercept_on", "1" if on else "0")
    db.set_setting("intercept_responses", "1" if responses else "0")
    if not on:                                   # release everything still waiting
        for f in c.pending.values():
            f.resume()
            if f.response is not None:           # held responses must be persisted
                c.finish(f)
        c.pending.clear()
    return {"intercept": on, "responses": responses}


@app.get("/api/intercept/queue")
async def intercept_queue():
    c = _core()
    out = []
    for f in c.pending.values():
        item = {
            "id": f.id,
            "method": f.request.method,
            "url": f.request.pretty_url,
            "headers": [[k, v] for k, v in f.request.headers.items(multi=True)],
            "body": f.request.get_text(strict=False) or "",
            "is_response": f.response is not None,
            "resp_status": f.response.status_code if f.response else None,
        }
        if f.response is not None:
            item["resp_headers"] = [[k, v] for k, v in
                                    f.response.headers.items(multi=True)]
            try:
                item["resp_body"] = f.response.get_text(strict=False) or ""
            except ValueError:
                item["resp_body"] = "(binary body — not editable)"
        out.append(item)
    return out


@app.post("/api/intercept/{fid}/forward")
async def intercept_forward(fid: str, e: Edit):
    c = _core()
    f = c.pending.pop(fid, None)
    if not f:
        return {"ok": False, "error": "not found"}
    f.request.method = e.method
    f.request.url = e.url
    f.request.headers.clear()
    for pair in e.headers:
        if len(pair) == 2 and str(pair[0]).strip():
            f.request.headers[str(pair[0])] = str(pair[1])
    f.request.text = e.body                      # also corrects Content-Length
    if f.response is not None and (e.resp_status is not None
                                   or e.resp_headers is not None
                                   or e.resp_body is not None):
        if e.resp_status is not None:
            f.response.status_code = int(e.resp_status)
        if e.resp_headers is not None:
            f.response.headers.clear()
            for pair in e.resp_headers:
                if len(pair) == 2 and str(pair[0]).strip():
                    f.response.headers[str(pair[0])] = str(pair[1])
        if e.resp_body is not None:
            try:
                f.response.text = e.resp_body    # also corrects Content-Length
            except ValueError:
                pass
    f.resume()
    if f.response is not None:                   #  bug: held responses were lost
        c.finish(f)
    return {"ok": True}


@app.post("/api/intercept/{fid}/drop")
async def intercept_drop(fid: str):
    c = _core()
    f = c.pending.pop(fid, None)
    if f:
        f.kill()
    return {"ok": True}


@app.post("/api/intercept/drop-all")
async def intercept_drop_all():
    """Kill every held flow at once — panic button for the queue."""
    c = _core()
    n = 0
    for f in list(c.pending.values()):
        try:
            f.kill()
            n += 1
        except Exception:
            pass
    c.pending.clear()
    return {"ok": True, "dropped": n}


# ------------------------------------------------------------ WS intercept
class WSInterceptCfg(BaseModel):
    on: bool
    dirs: list[str] = Field(default=["c2s", "s2c"])


@app.post("/api/wsintercept/toggle")
async def wsintercept_toggle(cfg: WSInterceptCfg):
    """Arm/disarm WebSocket frame interception and pick which directions hold.

    Turning it off releases every held frame unchanged, exactly like the HTTP
    intercept panic button.
    """
    c = _core()
    dirs = [d for d in cfg.dirs if d in ("c2s", "s2c")] or ["c2s", "s2c"]
    c.ws_intercept_on = cfg.on
    c.ws_intercept_dirs = dirs
    db.set_setting("ws_intercept_on", "1" if cfg.on else "0")
    db.set_setting("ws_intercept_dirs", json.dumps(dirs))
    released = c.release_all_ws() if not cfg.on else 0
    return {"ok": True, "on": cfg.on, "dirs": dirs, "released": released}


@app.get("/api/wsintercept/queue")
async def wsintercept_queue():
    """Held WebSocket frames, newest last."""
    c = _core()
    out = []
    for hid, s in c.pending_ws.items():
        m = s["msg"]
        out.append({
            "id": hid,
            "host": s["flow"].request.host,
            "path": s["flow"].request.path,
            "direction": s["direction"],
            "dir_key": s["dir_key"],
            "is_text": m.is_text,
            "payload": m.text if m.is_text else m.content[:1000].hex(),
        })
    return out


@app.post("/api/wsintercept/{hid}/forward")
async def wsintercept_forward(hid: str, body: dict = None):
    """Forward a held frame, optionally replacing its text (text frames only)."""
    c = _core()
    s = c.pending_ws.get(hid)
    if not s:
        return {"ok": False, "error": "not found (auto-forwarded or already released)"}
    text = (body or {}).get("text")
    if text is not None:
        if not s["msg"].is_text:
            raise HTTPException(400, "binary frames cannot be text-edited — "
                                     "drop or forward them as-is")
        s["text"] = str(text)
    s["action"] = "forward"
    s["event"].set()
    return {"ok": True}


@app.post("/api/wsintercept/{hid}/drop")
async def wsintercept_drop(hid: str):
    c = _core()
    s = c.pending_ws.get(hid)
    if not s:
        return {"ok": False, "error": "not found"}
    s["action"] = "drop"
    s["event"].set()
    return {"ok": True}


@app.post("/api/wsintercept/drop-all")
async def wsintercept_drop_all():
    """Drop EVERY held frame (panic button)."""
    c = _core()
    n = 0
    for s in list(c.pending_ws.values()):
        s["action"] = "drop"
        s["event"].set()
        n += 1
    return {"ok": True, "dropped": n}


# ---------------------------------------------------------------- Rules
class MNRRule(BaseModel):
    enabled: bool = True
    target: str = Field(..., pattern="^(request_url|request_header|request_body|"
                                        "response_header|response_body)$")
    match: str
    replace: str = ""


class MNRRules(BaseModel):
    rules: list[MNRRule] = []


@app.post("/api/rules/mnr")
async def set_mnr(r: MNRRules):
    c = _core()
    c.mnr_rules = [x.model_dump() for x in r.rules]
    db.set_setting("mnr_rules", json.dumps(c.mnr_rules))
    return {"ok": True, "count": len(c.mnr_rules)}


class InterceptCfg(BaseModel):
    url_regex: str = ""


@app.post("/api/rules/intercept")
async def set_intercept_cfg(cfg: InterceptCfg):
    if cfg.url_regex:
        try:
            import re as _re
            _re.compile(cfg.url_regex)
        except Exception as e:
            raise HTTPException(400, f"bad regex: {e}")
    db.set_setting("intercept_url_regex", cfg.url_regex)
    return {"ok": True}


class TLSPassthrough(BaseModel):
    hosts: list[str] = []


@app.post("/api/rules/tls")
async def set_tls(r: TLSPassthrough):
    import re as _re
    for h in r.hosts:
        try:
            _re.compile(h)
        except Exception as e:
            raise HTTPException(400, f"bad regex {h!r}: {e}")
    _core().compile_passthrough(json.dumps(r.hosts))
    db.set_setting("tls_passthrough", json.dumps(r.hosts))
    return {"ok": True, "count": len(r.hosts)}


@app.post("/api/rules/tls-insecure")
async def set_tls_insecure(r: TLSPassthrough):
    """hosts whose upstream TLS certificate myproxy should NOT verify
    (for intercepting self-signed lab targets). Opt-in, off by default."""
    import re as _re
    for h in r.hosts:
        try:
            _re.compile(h)
        except Exception as e:
            raise HTTPException(400, f"bad regex {h!r}: {e}")
    _core().compile_insecure(json.dumps(r.hosts))
    db.set_setting("tls_insecure", json.dumps(r.hosts))
    return {"ok": True, "count": len(r.hosts)}


# ---------------------------------------------------------------- Repeater
class RepeatReq(BaseModel):
    raw: str
    scheme: str = "https"
    # D6 correct (2026-11-19): was `str | None` while RepeatTab (the saved-tab
    # model) types it `bool` — sending a tab's natural JSON (`through_proxy:
    # true`) to /api/repeater/send 422'd. Accept both shapes: a bool True
    # routes through THIS engine's proxy port, False/empty means direct.
    through_proxy: str | bool | None = None
    follow_redirects: bool = False
    timeout: int = 30
    # cookie-jar auto-attach — attach cookies seen through the proxy for
    # this request's host (jar values win over stale template values)
    use_jar: bool = False
    # TLS impersonation — send with a real browser's JA4 fingerprint
    impersonate: str = ""


def _jar_cookie_for(raw: str) -> str | None:
    """Resolve the merged cookie-jar header for a raw request template."""
    import re as _re
    m = _re.search(r"(?im)^host:\s*(\S+)", raw)
    if not m:
        return None
    host = m.group(1).split(":")[0]
    cm = _re.search(r"(?im)^cookie:\s*(.*)$", raw)
    existing = cm.group(1).strip() if cm else ""
    return db.cookie_header_for(host, existing)


def _engine_proxy_url() -> str:
    """This engine's own proxy URL. D6 companion: the frontend's
    `127.0.0.1:8080` fallback can point at the wrong port when the engine
    runs on configured ports — the server always knows the real one."""
    return f"http://127.0.0.1:{os.environ.get('MYPROXY_PROXY_PORT', '8080')}"


@app.post("/api/repeater/send")
async def repeater_send(r: RepeatReq):
    tp = r.through_proxy
    if isinstance(tp, bool):                # D6: natural tab JSON (bool) form
        tp = _engine_proxy_url() if tp else None
    return await repeater.send(r.raw, r.scheme, tp,
                               r.follow_redirects, r.timeout,
                               cookie_header=_jar_cookie_for(r.raw)
                               if r.use_jar else None,
                               impersonate=(r.impersonate or "").strip() or None)


class RepeatTab(BaseModel):
    name: str
    raw: str = ""
    scheme: str = "https"
    follow_redirects: bool = False
    through_proxy: bool = False
    use_jar: bool = False
    impersonate: str = ""          # browser TLS fingerprint per tab


class RepeatTabs(BaseModel):
    tabs: list[RepeatTab] = []


@app.get("/api/repeater/tabs")
async def repeater_tabs_get():
    """Saved Repeater tabs — sessions survive restarts, unlike Burp's."""
    try:
        return json.loads(db.get_setting("repeater_tabs", "[]"))
    except json.JSONDecodeError:
        return []


@app.post("/api/repeater/tabs")
async def repeater_tabs_set(r: RepeatTabs):
    tabs = [t.model_dump() for t in r.tabs][:50]
    db.set_setting("repeater_tabs", json.dumps(tabs))
    return {"ok": True, "count": len(tabs)}


# ---------------------------------------------------------------- Decoder
class DecodeReq(BaseModel):
    text: str
    chain: list[str]


@app.post("/api/decoder")
async def decode(r: DecodeReq):
    return {"result": decoder.run(r.chain, r.text)}


@app.post("/api/decoder/smart")
async def smart(r: DecodeReq):
    return {"candidates": decoder.smart_decode(r.text)}


# ---------------------------------------------------------------- JWT
class JWTToken(BaseModel):
    token: str


class JWTSecret(JWTToken):
    secret: str


class JWTEdit(JWTSecret):
    header: dict | None = None
    payload: dict | None = None


@app.post("/api/jwt/decode")
async def jwt_decode(r: JWTToken):
    try:
        return jwtutil.decode(r.token)
    except jwtutil.JWTError as e:
        raise HTTPException(400, str(e))


@app.post("/api/jwt/verify")
async def jwt_verify(r: JWTSecret):
    try:
        return {"valid": jwtutil.verify_hs256(r.token, r.secret)}
    except jwtutil.JWTError as e:
        raise HTTPException(400, str(e))


@app.post("/api/jwt/resign")
async def jwt_resign(r: JWTEdit):
    try:
        return {"token": jwtutil.resign_hs256(
            r.token, r.secret, r.header, r.payload)}
    except jwtutil.JWTError as e:
        raise HTTPException(400, str(e))


@app.post("/api/jwt/none")
async def jwt_none(r: JWTToken):
    try:
        return {"token": jwtutil.alg_none(r.token)}
    except jwtutil.JWTError as e:
        raise HTTPException(400, str(e))


# ---------------------------------------------------------------- Comparer
class CompareReq(BaseModel):
    a: str
    b: str


@app.post("/api/comparer")
async def compare(r: CompareReq):
    return {"diff": comparer.diff(r.a, r.b)}


# ---------------------------------------------------------------- Intruder
class AttackReq(BaseModel):
    template: str
    payloads: list[str] = []
    payload_sets: list[list[str]] = []
    scheme: str = "https"
    mode: str = "sniper"
    concurrency: int = 5
    delay: float = 0.2
    grep: str | None = None
    # payload processing (Burp calls these payload processing rules)
    processor: str = "none"
    prefix: str = ""
    suffix: str = ""
    # cookie-jar auto-attach for authenticated fuzzing
    use_jar: bool = False
    # login-macro — replayed once before the attack, cookies injected
    macro_id: int = 0


ATTACKS: dict[str, dict] = {}


@app.post("/api/intruder/start")
async def intruder_start(r: AttackReq):
    if r.mode not in intruder.MODES:
        raise HTTPException(400, f"mode must be one of {intruder.MODES}")
    try:
        _, url, _, _ = repeater.parse_raw(r.template, r.scheme)
    except repeater.RequestParseError as e:
        raise HTTPException(400, f"bad request template: {e}")
    if not scope.in_scope(url):
        return {"error": "Target is out of scope. Add it to scope first."}
    sets = r.payload_sets or [r.payloads]
    if not any(sets):
        raise HTTPException(400, "no payloads given")
    macro_cookie = await _macro_cookie(r.macro_id)   # None when no macro
    if macro_cookie is None and r.macro_id:
        raise HTTPException(400, "login macro failed — see the Macros tab")
    _note_tool("intruder", url)
    positions = intruder._positions(r.template)
    if r.mode in ("pitchfork", "cluster_bomb"):
        if positions < 2:
            raise HTTPException(400,
                                f"{r.mode} needs at least 2 §positions§ in the template")
        if len(sets) < positions:
            raise HTTPException(400,
                                f"{r.mode} needs one payload list per position "
                                f"({positions} positions found, {len(sets)} lists given)")
    attack_id = f"a{int(time.time() * 1000)}-{len(ATTACKS) + 1}"
    cancel = asyncio.Event()
    core = _core()

    def on_result(res):
        core.broadcast({"type": "intruder", "attack": attack_id, "result": res})

    async def runner():
        try:
            results = await intruder.run_attack(
                r.template, sets, r.scheme, r.mode,
                max(1, min(r.concurrency, 50)), max(0.0, r.delay),
                r.grep, on_result, cancel,
                processor=r.processor, prefix=r.prefix, suffix=r.suffix,
                cookie_header=macro_cookie if macro_cookie else
                (_jar_cookie_for(r.template) if r.use_jar else None))
            summary = {"count": len(results),
                       "anomalies": sum(1 for x in results if x.get("anomaly"))}
            ATTACKS[attack_id].update(done=True, results=results, summary=summary)
            core.broadcast({"type": "intruder_done", "attack": attack_id,
                            "summary": summary})
        except Exception as e:                    # keep the UI informed
            ATTACKS[attack_id].update(done=True, results=[], error=str(e))
            core.broadcast({"type": "intruder_done", "attack": attack_id,
                            "summary": {"error": str(e)}})

    ATTACKS[attack_id] = {"task": asyncio.create_task(runner()), "cancel": cancel,
                          "results": [], "done": False, "started": time.time()}
    # keep memory bounded: remember the last 20 attacks
    while len(ATTACKS) > 20:
        old = min(ATTACKS, key=lambda k: ATTACKS[k]["started"])
        if not ATTACKS[old]["done"]:
            break
        del ATTACKS[old]
    return _job_ack("attack", attack_id)


@app.post("/api/intruder/{attack_id}/stop")
async def intruder_stop(attack_id: str):
    a = ATTACKS.get(attack_id)
    if not a:
        raise HTTPException(404, "unknown attack")
    a["cancel"].set()
    return {"ok": True}


@app.get("/api/intruder/{attack_id}")
async def intruder_status(attack_id: str):
    a = ATTACKS.get(attack_id)
    if not a:
        raise HTTPException(404, "unknown attack")
    return {"done": a["done"], "count": len(a["results"]),
            "summary": a.get("summary"), "error": a.get("error"),
            "results": a["results"]}


@app.get("/api/intruder/{attack_id}/results.csv")
async def intruder_results_csv(attack_id: str):
    a = ATTACKS.get(attack_id)
    if not a:
        raise HTTPException(404, "unknown attack")
    import csv as _csv
    import io as _io
    buf = _io.StringIO()
    w = _csv.writer(buf)
    w.writerow(["#", "position", "payload", "status", "length", "ms",
                "grep_match", "anomaly", "error"])
    for i, x in enumerate(a["results"], 1):
        w.writerow([i, _csv_cell(x.get("pos", "")),
                    _csv_cell(x.get("payload", "")),
                    x.get("status", ""), x.get("length", ""), x.get("ms", ""),
                    int(bool(x.get("match"))), int(bool(x.get("anomaly"))),
                    _csv_cell(x.get("error", ""))])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition":
                                      f'attachment; filename="intruder-{attack_id}.csv"'})


# ------------------------------------------------- Login macros
async def _macro_cookie(mid: int) -> str | None:
    """Replay a macro once now; return its Cookie header (None if mid=0)."""
    if not mid:
        return None
    m = db.get_macro(mid)
    if not m:
        return None
    res = await macro.run_macro(m["requests"], m.get("scheme", "https"),
                                m.get("expect"))
    if not res["ok"]:
        return None
    return macro.cookie_header_from(res["cookies"])


def _macro_scope_guard(requests: list[str]):
    for h in macro.macro_scope_hosts(requests):
        if not scope.in_scope(f"http://{h}/"):
            raise HTTPException(400, f"macro touches out-of-scope host: {h}")


class MacroReq(BaseModel):
    name: str
    requests: list[str]
    expect: dict = {}
    scheme: str = "https"


class MacroFromHistoryReq(BaseModel):
    name: str
    ids: list[int]
    expect: dict = {}


@app.get("/api/macros")
async def macros_list():
    return db.list_macros()


@app.post("/api/macros")
async def macros_save(r: MacroReq):
    if not r.requests:
        raise HTTPException(400, "no requests given")
    if len(r.requests) > 6:
        raise HTTPException(400, "6 requests max per macro — keep it tight")
    _macro_scope_guard(r.requests)
    return {"id": db.save_macro(r.name, r.requests, r.expect, r.scheme)}


@app.delete("/api/macros/{mid}")
async def macros_delete(mid: int):
    if not db.delete_macro(mid):
        raise HTTPException(404, "unknown macro")
    return {"ok": True}


@app.post("/api/macros/{mid}/test")
async def macros_test(mid: int):
    """Run the macro live; return the full transcript + harvested cookies."""
    m = db.get_macro(mid)
    if not m:
        raise HTTPException(404, "unknown macro")
    res = await macro.run_macro(m["requests"], m.get("scheme", "https"),
                                m.get("expect"))
    res["cookie_header"] = macro.cookie_header_from(res["cookies"])
    return res


@app.post("/api/macros/from_history")
async def macros_from_history(r: MacroFromHistoryReq):
    """Build a macro from captured flows (History → Send to Macro)."""
    if not r.ids:
        raise HTTPException(400, "no flow ids given")
    conn = connect_db()
    raws, scheme = [], "https"
    for i in r.ids[:6]:
        row = conn.execute(
            "SELECT req_headers, req_body, scheme FROM history WHERE id=?",
            (i,)).fetchone()
        if not row:
            raise HTTPException(404, f"history {i} not found")
        body = (row["req_body"] or b"").decode("utf-8", "replace")
        raws.append((row["req_headers"] or "").strip() +
                    ("\n\n" + body if body else "") + "\n")
        scheme = row["scheme"] or scheme
    _macro_scope_guard(raws)
    mid = db.save_macro(r.name, raws, r.expect, scheme)
    _core().broadcast({"type": "macros"})
    return {"id": mid, "n": len(raws), "scheme": scheme}


# ------------------------------------------------ Nuclei template engine
NUCLEI_JOBS: dict[str, dict] = {}


def _nuclei_default_dir() -> str:
    return os.environ.get("MYPROXY_NUCLEI_DIR") or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "nuclei-templates")


class NucleiRunReq(BaseModel):
    urls: list[str]
    templates: str = ""            # dir/file; empty → shipped set
    tags: str = ""
    severity: str = ""
    ids: str = ""
    concurrency: int = Field(6, ge=1, le=20)
    delay: float = Field(0.0, ge=0, le=10)
    macro_id: int = 0              # login macro → cookies for every request
    oob: bool = True               # mint correlated OOB payloads when needed


@app.get("/api/nuclei/list")
async def nuclei_list(dir: str = "", tags: str = "", severity: str = "",
                      ids: str = ""):
    """Templates available to the engine + any load problems, honest list."""
    tdir = dir or _nuclei_default_dir()
    templates, problems = nuclei.load_templates(tdir)
    sel = nuclei.filter_templates(templates, tags=tags, severity=severity,
                                  ids=ids)
    return {
        "dir": tdir,
        "templates": [{"id": t.id, "name": t.name, "severity": t.severity,
                       "tags": t.tags, "author": t.author,
                       "requests": len(t.requests), "needs_oob": t.needs_oob}
                      for t in sel],
        "total": len(templates), "problems": problems[:50],
    }


@app.post("/api/nuclei/run")
async def nuclei_run(r: NucleiRunReq):
    if not r.urls:
        raise HTTPException(400, "no target URLs given")
    for u in r.urls:
        if not scope.in_scope(u):
            return {"error": f"Target is out of scope: {u}. "
                             "Add it to scope first."}
    tdir = r.templates or _nuclei_default_dir()
    templates, problems = nuclei.load_templates(tdir)
    sel = nuclei.filter_templates(templates, tags=r.tags,
                                  severity=r.severity, ids=r.ids)
    if not sel:
        raise HTTPException(400, f"no runnable templates in {tdir} "
                                 f"({len(templates)} loaded, "
                                 f"{len(problems)} bad)")
    nu_cookies = None
    for u in r.urls:
        _note_tool("nuclei", u)
    if r.macro_id:
        m = db.get_macro(r.macro_id)
        if not m:
            raise HTTPException(404, "macro not found")
        res = await macro.run_macro(m["requests"], m.get("scheme", "https"),
                                    m.get("expect"))
        if not res["ok"]:
            raise HTTPException(400, "login macro failed — " + res["reason"])
        nu_cookies = res["cookies"]
    job_id = f"n{int(time.time() * 1000)}-{len(NUCLEI_JOBS) + 1}"
    cancel = asyncio.Event()
    core = _core()
    progress = {"done": 0, "total": len(sel), "hits": 0}

    # per-template OOB payloads — every needs_oob template gets its
    # own correlated token so a callback attributes back to the exact
    # template that fired it (shown in the OOB tab's origin column).
    oob_factory = None
    if r.oob and any(t.needs_oob for t in sel):
        try:
            if oob._state["server"] is None:
                await oob.start()
        except OSError:
            pass
        if oob._state["server"] is not None:
            def oob_factory(t: nuclei.NTemplate) -> str:
                payload = oob.new_token(origin={
                    "kind": "nuclei", "label": t.id,
                    "auto_issue": False, "severity": t.severity})
                return payload["url"]

    def on_result(f):
        core.broadcast({"type": "nuclei", "job": job_id, "finding": f})

    async def runner():
        try:
            findings, stats = await nuclei.run_nuclei(
                sel, r.urls, concurrency=r.concurrency, delay=r.delay,
                on_result=on_result, cancel=cancel, progress=progress,
                oob_url=oob_factory, cookies=nu_cookies)
            NUCLEI_JOBS[job_id].update(done=True, findings=findings,
                                       stats=stats)
            core.broadcast({"type": "nuclei_done", "job": job_id,
                            "stats": stats})
        except Exception as e:
            NUCLEI_JOBS[job_id].update(done=True, findings=[], error=str(e))
            core.broadcast({"type": "nuclei_done", "job": job_id,
                            "stats": {"error": str(e)}})

    NUCLEI_JOBS[job_id] = {"task": asyncio.create_task(runner()),
                           "cancel": cancel, "findings": [], "done": False,
                           "started": time.time(), "progress": progress}
    while len(NUCLEI_JOBS) > 10:       # keep memory bounded
        old = min(NUCLEI_JOBS, key=lambda k: NUCLEI_JOBS[k]["started"])
        if not NUCLEI_JOBS[old]["done"]:
            break
        del NUCLEI_JOBS[old]
    return _job_ack("job", job_id, templates=len(sel))


@app.post("/api/nuclei/{job_id}/stop")
async def nuclei_stop(job_id: str):
    j = NUCLEI_JOBS.get(job_id)
    if not j:
        raise HTTPException(404, "unknown job")
    j["cancel"].set()
    return {"ok": True}


@app.get("/api/nuclei/{job_id}")
async def nuclei_status(job_id: str):
    j = NUCLEI_JOBS.get(job_id)
    if not j:
        raise HTTPException(404, "unknown job")
    return {"done": j["done"], "progress": j["progress"],
            "count": len(j["findings"]), "findings": j["findings"],
            "stats": j.get("stats"), "error": j.get("error")}


@app.get("/api/nuclei/{job_id}/results.csv")
async def nuclei_results_csv(job_id: str):
    j = NUCLEI_JOBS.get(job_id)
    if not j:
        raise HTTPException(404, "unknown job")
    import csv as _csv
    import io as _io
    buf = _io.StringIO()
    w = _csv.writer(buf)
    w.writerow(["severity", "template", "title", "url", "detail"])
    for f in j["findings"]:
        w.writerow([_csv_cell(f.get("severity", "")),
                    _csv_cell(f.get("template", "")),
                    _csv_cell(f.get("title", "")), _csv_cell(f.get("url", "")),
                    _csv_cell(f.get("detail", ""))])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition":
                                      f'attachment; filename="nuclei-{job_id}.csv"'})


# --------------------------------------------- Request smuggling probes
class SmuggleRunReq(BaseModel):
    url: str
    timeout: float = Field(6.0, ge=1.0, le=30.0)
    # D10 correct (2026-11-19, found in this round): was `str` only — the natural
    # JSON form (a list, exactly what run_smuggle consumes) 422'd with
    # "Input should be a valid string". Accept both shapes.
    probes: str | list[str] = ""   # comma list or array; empty → all


@app.post("/api/smuggle/run")
async def smuggle_run(r: SmuggleRunReq):
    """Run the raw-socket smuggling suite against one origin.

    Runs inline (the whole suite is a handful of requests, bounded by the
    per-probe timeout) and streams each result to the UI over WebSocket.
    Verdicts: vulnerable / suspicious / not_vulnerable / error.
    """
    if not scope.in_scope(r.url):
        return {"error": f"Target is out of scope: {r.url}. "
                         "Add it to scope first."}
    raw_probes = ",".join(r.probes) if isinstance(r.probes, list) else r.probes
    probes = [p for p in raw_probes.split(",") if p.strip()] or None
    _note_tool("smuggle", r.url)
    core = _core()

    def on_result(res):
        core.broadcast({"type": "smuggle", "result": res})

    try:
        results = await smuggle.run_smuggle(r.url, probes=probes,
                                            timeout=r.timeout,
                                            on_result=on_result)
    except Exception as e:
        raise HTTPException(500, f"smuggle probes failed: {e}")
    core.broadcast({"type": "smuggle_done", "url": r.url,
                    "worst": smuggle.worst_verdict(results)})
    return {"url": r.url, "results": results,
            "worst": smuggle.worst_verdict(results)}


@app.get("/api/wordlists")
async def wordlists():
    """Built-in wordlists — load straight into an Intruder payload set."""
    import os as _os
    wl_dir = _os.path.join(_os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__))), "wordlists")
    out = []
    if _os.path.isdir(wl_dir):
        for fn in sorted(_os.listdir(wl_dir)):
            if fn.endswith(".txt"):
                p = _os.path.join(wl_dir, fn)
                try:
                    with open(p, "rb") as f:
                        n = sum(1 for _ in f)
                    out.append({"name": fn[:-4], "lines": n})
                except OSError:
                    continue
    return out


@app.get("/api/wordlists/{name}")
async def wordlist_get(name: str, limit: int = 50000):
    import os as _os
    if not _re_secure_name(name):
        raise HTTPException(400, "bad name")
    wl_dir = _os.path.join(_os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__))), "wordlists")
    p = _os.path.join(wl_dir, name + ".txt")
    if not _os.path.isfile(p):
        raise HTTPException(404, "unknown wordlist")
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        lines = [ln.rstrip("\n") for ln in f][:max(1, min(limit, 200000))]
    return {"name": name, "lines": lines}


def _re_secure_name(name: str) -> bool:
    import re as _re
    return bool(_re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", name))


# ---------------------------------------------------------------- Issues / report
@app.get("/api/proxyaddr")
async def proxyaddr():
    """Proxy listen address for the console copy (field report C6): the UI
    must show the CONFIGURED port (MYPROXY_PROXY_PORT), not a hardcoded
    127.0.0.1:8080."""
    port = os.environ.get("MYPROXY_PROXY_PORT", "8080")
    return {"proxy": f"127.0.0.1:{port}"}


def _job_ack(kind: str, jid: str, **extra) -> dict:
    """Unified job-start ack (field report C5): every start endpoint returns
    its legacy per-kind key (scan/race/attack/job/fuzz) PLUS a common `id`,
    so callers and harnesses stop guessing which key to read."""
    d = {kind: jid, "id": jid}
    d.update(extra)
    return d


@app.get("/api/issues/summary")
async def issues_summary():
    """Badge-sized answer: the console fetched the full
    issues list (~120 KB on a real session) every 3 s only to show a count
    and an alert colour. Same rows and dedupe as /api/issues, tiny reply."""
    rows = await issues()
    return {"total": len(rows),
            "alert": any(r.get("severity") in ("High", "Medium") for r in rows)}


@app.get("/api/issues")
async def issues(severity: str = "", limit: int = 500, dedupe: str = "1"):
    where, args = ["1=1"], []
    if severity in ("High", "Medium", "Low", "Info"):
        where.append("i.severity = ?"); args.append(severity)
    rows = connect_db().execute(
        f"SELECT i.severity, i.title, i.detail, h.host, h.path, i.history_id "
        f"FROM issues i JOIN history h ON h.id = i.history_id "
        f"WHERE {' AND '.join(where)} "
        f"ORDER BY CASE i.severity WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 "
        f"WHEN 'Low' THEN 2 ELSE 3 END LIMIT ?",
        args + [max(1, min(limit, 2000))]).fetchall()
    out = [dict(r) for r in rows]
    # the docket fingerprint travels with every issue row so the UI can
    # confirm/deny without recomputing hashes. Additive — harmless elsewhere.
    from .retest import fingerprint as _fp
    for r in out:
        r["fp"] = _fp(r["severity"], r["title"], r["host"])
    # C4 (field report): the same passive finding re-fires per response and
    # drowned triage in noise (55 issues / 40 Info on the field drive).
    # Collapse by (title, host, digit-normalised path); keep the first row and
    # count the rest. dedupe=0 shows the raw list.
    if dedupe.lower() not in ("0", "false", "no"):
        seen: dict = {}
        collapsed = []
        for r in out:
            key = (r["title"], r["host"], re.sub(r"\d+", "N", r.get("path") or ""))
            if key in seen:
                seen[key]["occurrences"] += 1
                continue
            r["occurrences"] = 1
            seen[key] = r
            collapsed.append(r)
        out = collapsed
    return out


@app.get("/api/report.md")
async def report_md():
    md = report.build_markdown()
    return PlainTextResponse(md, media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition":
                                      'attachment; filename="myproxy-report.md"'})


@app.get("/api/report.html")
async def report_html():
    """Self-contained HTML report. Served with a `sandbox` CSP so the
    report can never execute anything, even though its content is escaped."""
    html = report.build_html()
    return PlainTextResponse(
        html, media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="myproxy-report.html"',
                 "Content-Security-Policy": "sandbox"})


# ---------------------------------------------------------------- Sitemap
@app.get("/api/sitemap")
async def sitemap(q: str = ""):
    """Target sitemap tree: every distinct host+path you have hit."""
    rows = db.sitemap()
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r["host"].lower() or ql in r["path"].lower()]
    return rows[:5000]


# ---------------------------------------------------------------- Cookies
@app.get("/api/cookies")
async def cookies(q: str = ""):
    """Every cookie set through the proxy, with its flags."""
    rows = db.cookies()
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r["host"].lower() or ql in r["name"].lower()]
    return rows[:2000]


# ---------------------------------------------------------------- Active scan
SCANS: dict[str, dict] = {}


class ScanReq(BaseModel):
    history_id: int
    probes: list[str] = []
    scheme: str = "https"
    concurrency: int = 4
    delay: float = 0.15
    macro_id: int = 0              # login macro → mid-scan auto-reauth
    impersonate: str = ""          # browser TLS fingerprint (curl_cffi)


@app.get("/api/scan/probes")
async def scan_probes():
    """Probe catalogue for the UI checkboxes (kind: param = per-parameter,
    flow = whole-request, runs once)."""
    return [
        {"name": "xss", "title": "Reflected XSS", "sev": "High", "kind": "param",
         "desc": "Marker reflected unencoded"},
        {"name": "sqli", "title": "SQL errors", "sev": "High", "kind": "param",
         "desc": "Quote probe triggers DB error"},
        {"name": "traversal", "title": "Path traversal", "sev": "High", "kind": "param",
         "desc": "passwd marker in response"},
        {"name": "ssti", "title": "Template injection", "sev": "High", "kind": "param",
         "desc": "{{7*7}} evaluates to 49"},
        {"name": "openredir", "title": "Open redirect", "sev": "Medium", "kind": "param",
         "desc": "redirect params point off-site"},
        {"name": "crlf", "title": "CRLF / header injection", "sev": "Medium",
         "kind": "param", "desc": "injected header in response"},
        {"name": "reflect", "title": "Reflection recon", "sev": "Info", "kind": "param",
         "desc": "value echoed in response"},
        {"name": "ssrf", "title": "SSRF (OOB)", "sev": "High", "kind": "param",
         "desc": "URL params get an OOB token; callback + cloud-metadata "
                 "probe"},
        {"name": "methods", "title": "Risky HTTP verbs", "sev": "Medium", "kind": "flow",
         "desc": "OPTIONS advertises PUT/DELETE/TRACE"},
        {"name": "cors", "title": "CORS misconfiguration", "sev": "High", "kind": "flow",
         "desc": "arbitrary Origin reflected"},
        {"name": "hosthdr", "title": "Host-header reflection", "sev": "Medium",
         "kind": "flow", "desc": "poisoning prerequisite"},
        {"name": "listing", "title": "Directory listing", "sev": "Medium", "kind": "flow",
         "desc": "autoindex on the path"},
    ]


@app.post("/api/scan/start")
async def scan_start(r: ScanReq):
    """Actively probe ONE captured request's parameters (scope-gated)."""
    row = connect_db().execute(
        "SELECT url, req_headers, req_body FROM history WHERE id=?",
        (r.history_id,)).fetchone()
    if not row:
        raise HTTPException(404, "history item not found")
    url = row["url"]
    if not scope.in_scope(url):
        return {"error": "Target is out of scope. Add it to scope first."}
    _note_tool("scanner", url)
    from urllib.parse import urlsplit
    scheme = urlsplit(url).scheme or r.scheme
    raw = (row["req_headers"] or "") +\
          (("\n\n" + (row["req_body"] or b"").decode("utf-8", "replace"))
           if row["req_body"] else "") + "\n"
    scan_id = f"s{int(time.time() * 1000)}-{len(SCANS) + 1}"
    cancel = asyncio.Event()
    core = _core()

    provider = None
    if r.macro_id:
        m = db.get_macro(r.macro_id)
        if not m:
            raise HTTPException(404, "macro not found")

        def _on_reauth(transcript, ok):
            core.broadcast({"type": "reauth", "scan": scan_id, "ok": ok})

        provider = macro.ReauthProvider(m["requests"], scheme,
                                        m.get("expect"),
                                        on_reauth=_on_reauth)

    def on_result(finding):
        core.broadcast({"type": "scan", "scan": scan_id, "finding": finding})

    async def runner():
        try:
            findings = await active.run_scan(
                raw, scheme, r.probes or None,
                max(1, min(r.concurrency, 10)), max(0.0, r.delay),
                on_result, cancel, reauth=provider,
                impersonate=(r.impersonate or "").strip() or None)
            # findings land in the shared Issues table so passive + active
            # findings end up in ONE report
            if findings:
                db.save_issues(r.history_id, [
                    {"severity": f["severity"], "title": f["title"],
                     "detail": f"[{f['probe']}] {f['detail']}"}
                    for f in findings])
            summary = {"count": len(findings)}
            SCANS[scan_id].update(done=True, findings=findings, summary=summary)
            core.broadcast({"type": "scan_done", "scan": scan_id,
                            "summary": summary})
        except Exception as e:
            SCANS[scan_id].update(done=True, findings=[], error=str(e))
            core.broadcast({"type": "scan_done", "scan": scan_id,
                            "summary": {"error": str(e)}})

    SCANS[scan_id] = {"task": asyncio.create_task(runner()), "cancel": cancel,
                      "findings": [], "done": False, "started": time.time(),
                      "history_id": r.history_id}
    while len(SCANS) > 20:
        old = min(SCANS, key=lambda k: SCANS[k]["started"])
        if not SCANS[old]["done"]:
            break
        del SCANS[old]
    return _job_ack("scan", scan_id)


@app.post("/api/scan/{scan_id}/stop")
async def scan_stop(scan_id: str):
    s = SCANS.get(scan_id)
    if not s:
        raise HTTPException(404, "unknown scan")
    s["cancel"].set()
    return {"ok": True}


@app.get("/api/scan/{scan_id}")
async def scan_status(scan_id: str):
    s = SCANS.get(scan_id)
    if not s:
        raise HTTPException(404, "unknown scan")
    return {"done": s["done"], "count": len(s["findings"]),
            "summary": s.get("summary"), "error": s.get("error"),
            "findings": s["findings"]}


# ---------------------------------------------------------------- Endpoints
@app.get("/api/endpoints/count")
async def endpoints_count():
    """Badge-sized answer: count only, capped like the list view."""
    n = connect_db().execute("SELECT COUNT(*) FROM endpoints").fetchone()[0]
    return {"total": min(n, 4000)}


@app.get("/api/endpoints")
async def endpoints(q: str = ""):
    sql = ("SELECT host, path, method, source, first_seen, last_seen "
           "FROM endpoints")
    args = []
    if q:
        sql += " WHERE path LIKE ? OR host LIKE ?"
        args += [f"%{q}%", f"%{q}%"]
    sql += " ORDER BY host, method, path LIMIT 4000"
    rows = connect_db().execute(sql, args).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------- API spec import
class SpecImportReq(BaseModel):
    spec: dict | None = None
    spec_text: str = ""                    # raw YAML/JSON text (UI paste / file)
    base_url: str = ""


@app.post("/api/spec/import")
async def spec_import(r: SpecImportReq):
    spec = r.spec
    if not spec and r.spec_text.strip():
        import yaml as _yaml
        try:
            spec = json.loads(r.spec_text)
        except ValueError:
            try:
                spec = _yaml.safe_load(r.spec_text)
            except Exception as e:
                raise HTTPException(400, f"spec is neither JSON nor YAML: {e}")
    if not isinstance(spec, dict):
        raise HTTPException(400, "no spec given")
    out = apispec.import_spec(spec, r.base_url or "")
    if "error" in out:
        raise HTTPException(400, out["error"])
    return out


# ------------------------------------------------------- HAR import
@app.post("/api/har/import")
async def har_import(har: dict):
    out = harimport.import_har(har)
    if "error" in out:
        raise HTTPException(400, out["error"])
    c = _core() if CORE is not None else None
    if c:
        c.broadcast({"type": "history"})
    return out


# ------------------------------------------------------- IDOR probes
class RawReq(BaseModel):
    raw: str
    scheme: str = "https"


@app.post("/api/idor/analyze")
async def idor_analyze(r: RawReq):
    """Find identifier-shaped params in a raw request — no network."""
    try:
        method, url, headers, body = repeater.parse_raw(r.raw, r.scheme)
    except repeater.RequestParseError as e:
        raise HTTPException(400, f"bad request template: {e}")
    ctype = next((v for k, v in (headers or {}).items()
                  if k.lower() == "content-type"), "")
    return idor.analyze(url, body, ctype)


class IdorRunReq(BaseModel):
    raw: str
    scheme: str = "https"
    param: str
    location: str = "query"
    values: list[dict] | None = None      # [{value, origin}] from /analyze
    identities: list[dict] = []
    use_jar: bool = False
    harvest: bool = True                  # mine History for real values
    history_id: int | None = None         # persist findings onto this row
    concurrency: int = 5


@app.post("/api/idor/run")
async def idor_run(r: IdorRunReq):
    try:
        method, url, headers, body = repeater.parse_raw(r.raw, r.scheme)
    except repeater.RequestParseError as e:
        raise HTTPException(400, f"bad request template: {e}")
    if not scope.in_scope(url):
        return {"error": "Target is out of scope. Add it to scope first."}
    _note_tool("idor", url)
    # auto-generate candidates when the UI just picked a param (one click):
    # variants_for() ± numbered ids / UUID mutations / wordlist, optionally
    # enriched with REAL values of the same param harvested from History.
    values = r.values
    if not values:
        ctype = next((v for k, v in (headers or {}).items()
                      if k.lower() == "content-type"), "")
        found = idor.analyze(url, body, ctype)
        pool = found.get(r.location, []) if r.location != "path"\
            else found.get("path", [])
        match = None
        if r.location == "path":
            want_idx = None
            if r.param.startswith("index:"):
                try:
                    want_idx = int(r.param.split(":", 1)[1])
                except ValueError:
                    pass
            match = next((p for p in pool if p["index"] == want_idx),
                         None)
        else:
            match = next((p for p in pool if p["name"] == r.param), None)
        if not match:
            raise HTTPException(400,
                                f"param {r.param!r} not found in the "
                                f"request ({r.location}) — run analyze")
        harvested = idor.harvest(r.param, match["value"])\
            if (r.harvest and r.location != "path") else []
        values = idor.variants_for(match["value"], match["kind"], harvested)
    out = await idor.probe(r.raw, r.scheme, r.param, r.location,
                           values=values, identities=r.identities or None,
                           use_jar=r.use_jar,
                           concurrency=max(1, min(r.concurrency, 10)))
    out["variants_tried"] = len(values)
    if out.get("findings") and r.history_id:
        db.save_issues(r.history_id, out["findings"])
        c = _core() if CORE is not None else None
        if c:
            c.broadcast({"type": "issues"})
    return out


# --------------------------------------------------------- Webhooks
@app.get("/api/hooks/config")
async def hooks_get():
    return {**hooks.config(), "last": hooks.last_result()}


class HooksReq(BaseModel):
    enabled: bool | None = None
    url: str | None = None
    kind: str | None = None
    min_severity: str | None = None


@app.post("/api/hooks/config")
async def hooks_set(r: HooksReq):
    try:
        cfg = hooks.set_config(**r.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {**cfg, "last": hooks.last_result()}


@app.post("/api/hooks/test")
async def hooks_test():
    return await hooks.test_send()


# ---------------------------------------------------------------- WebSocket log
@app.get("/api/wsmsg")
async def wsmsg(limit: int = 200):
    rows = connect_db().execute(
        "SELECT id, ts, host, path, direction, is_text, payload FROM ws_messages "
        "ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),)).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------- Stats
@app.get("/api/stats")
async def stats():
    d = connect_db()
    total = d.execute("SELECT COUNT(*) FROM history").fetchone()[0]
    by_status = {str(r[0]): r[1] for r in d.execute(
        "SELECT status, COUNT(*) FROM history GROUP BY status ORDER BY status")}
    by_host = [{"host": r[0], "n": r[1]} for r in d.execute(
        "SELECT host, COUNT(*) n FROM history GROUP BY host ORDER BY n DESC LIMIT 12")]
    by_method = {r[0]: r[1] for r in d.execute(
        "SELECT method, COUNT(*) FROM history GROUP BY method")}
    by_mime = {r[0]: r[1] for r in d.execute(
        "SELECT mime, COUNT(*) n FROM history WHERE mime<>'' GROUP BY mime ORDER BY n DESC LIMIT 10")}
    times = [r[0] for r in d.execute(
        "SELECT duration_ms FROM history WHERE status>0 ORDER BY duration_ms LIMIT 5000")]
    avg = sum(times) // len(times) if times else 0
    p95 = times[int(len(times) * 0.95) - 1] if times else 0
    # "+status" stops the planner choosing idx_status (then sorting every
    # row by a column stored after the bodies); it walks idx_dur_status
    # backwards instead and reads only the 5 rows it returns
    slowest = [dict(r) for r in d.execute(
        "SELECT url, duration_ms FROM history WHERE +status>0 "
        "ORDER BY duration_ms DESC LIMIT 5")]
    timeline = [{"minute": r[0], "n": r[1]} for r in d.execute(
        "SELECT strftime('%H:%M', ts, 'unixepoch') m, COUNT(*) n FROM history "
        "WHERE ts > ? GROUP BY m ORDER BY m", (time.time() - 3600,))]
    issue_counts = {r[0]: r[1] for r in d.execute(
        "SELECT severity, COUNT(*) FROM issues GROUP BY severity")}
    ws_count = d.execute("SELECT COUNT(*) FROM ws_messages").fetchone()[0]
    return {"total": total, "by_status": by_status, "by_host": by_host,
            "by_method": by_method, "by_mime": by_mime, "avg_ms": avg,
            "p95_ms": p95, "slowest": slowest, "timeline": timeline,
            "issues": issue_counts, "ws_messages": ws_count}


# ---------------------------------------------------------------- Live updates
@app.websocket("/ws")
async def ws(sock: WebSocket):
    # CSRF: browsers attach Origin to WebSocket handshakes too.
    origin = sock.headers.get("origin", "")
    if origin and origin not in TRUSTED_ORIGINS:
        await sock.close(code=1008)
        return
    if API_TOKEN and not _hmac.compare_digest(
            sock.query_params.get("token") or "", API_TOKEN):
        await sock.close(code=1008)
        return
    await sock.accept()
    q = asyncio.Queue(maxsize=500)
    CORE.listeners.add(q)
    try:
        while True:
            await sock.send_json(await q.get())
    except WebSocketDisconnect:
        pass
    finally:
        CORE.listeners.discard(q)


# ================================================================  =====
# ------------------------------------------------ OOB (self-hosted Collaborator)
@app.get("/api/oob/status")
async def oob_status():
    # `hits` stays the INTEGER counter from oob.status(); the interaction
    # rows go under `rows` —  clobbered the counter with the list, and
    # the console banner rendered "[object Object] × N hit(s)".
    # hits whose token is NOT one we minted are marked
    # untrusted — anyone on the network can send a request to the OOB port,
    # so unrecognised callbacks are noise, not evidence.
    rows = db.oob_hits(limit=200)
    for r in rows:
        tok = str(r.get("token") or "")
        r["untrusted"] = not (tok.startswith("mpx") and oob.matches(tok))
    return {**oob.status(), "rows": rows}


@app.post("/api/oob/start")
async def oob_start():
    st = await oob.start()
    c = _core()
    c.broadcast({"type": "oob"})
    return st


@app.post("/api/oob/stop")
async def oob_stop():
    st = await oob.stop()
    _core().broadcast({"type": "oob"})
    return st


# ------------------------------------- OOB correlated token mint
class OobTokenReq(BaseModel):
    # D6 correct (2026-11-19): was `dict | None`, but a natural JSON mint from a
    # script or UI sends a plain string label — that 422'd. Accept both; a
    # string normalizes to {"kind": "manual", "label": ...} and oob.new_token
    # fills the remaining fields with setdefault.
    origin: dict | str | None = None
    history_id: int | None = None


@app.post("/api/oob/token")
async def oob_new_token(r: OobTokenReq | None = None):
    if oob._state["server"] is None:          # auto-start: the UI's only button
        try:
            await oob.start()
        except OSError:
            pass                              # port busy elsewhere — still mint;
    origin = r.origin if r else None
    if isinstance(origin, str):              # D6: string label → origin dict
        origin = {"kind": "manual", "label": origin}
    tok = oob.new_token(origin=origin,
                        history_id=(r.history_id if r else None))
    _core().broadcast({"type": "oob"})
    return tok


@app.get("/api/oob/hits")
async def oob_hits(limit: int = 200):
    return [dict(r) for r in db.oob_hits(limit=max(1, min(limit, 1000)))]


# ------------------------------------------------------- Authorization Matrix
class AuthzReq(BaseModel):
    raw: str
    scheme: str = "https"
    identities: list[dict] = []
    use_jar: bool = False


@app.post("/api/authz/run")
async def authz_run(r: AuthzReq):
    if not r.identities:
        raise HTTPException(400, "add at least one identity (name + cookie)")
    try:
        _, url, _, _ = repeater.parse_raw(r.raw, r.scheme)
    except repeater.RequestParseError as e:
        raise HTTPException(400, f"bad request template: {e}")
    if not scope.in_scope(url):
        return {"error": "Target is out of scope. Add it to scope first."}
    _note_tool("authmatrix", url)
    try:
        out = await authmatrix.run_matrix(
            r.raw, r.scheme, r.identities,
            base_cookie=_jar_cookie_for(r.raw) if r.use_jar else None)
        out["summary"] = authmatrix.verdict_summary(out.get("rows", []))
        return out
    except Exception as e:
        raise HTTPException(500, f"matrix failed: {e}")


# ----------------------------------------------------------------- Retest
@app.get("/api/retest/baseline")
async def retest_baseline():
    return retest.baseline_info()


@app.post("/api/retest/mark")
async def retest_mark():
    out = retest.mark_baseline()
    _core().broadcast({"type": "retest"})
    return out


@app.get("/api/retest/diff")
async def retest_diff():
    return retest.diff()


@app.post("/api/retest/clear")
async def retest_clear():
    return retest.clear_baseline()


# ---------------------------------------------------------------- GraphQL
class GraphQLReq(BaseModel):
    raw: str = ""           # Repeater-style raw request (preferred)
    url: str = ""           # or a plain endpoint URL
    headers: str = ""       # raw header text when url is used
    scheme: str = "https"


@app.post("/api/graphql/run")
async def graphql_run(r: GraphQLReq):
    if r.raw.strip():
        try:
            _, url, _, _ = repeater.parse_raw(r.raw, r.scheme)
        except repeater.RequestParseError as e:
            raise HTTPException(400, f"bad request template: {e}")
        if not scope.in_scope(url):
            return {"error": "Target is out of scope. Add it to scope first."}
        _note_tool("graphql", url)
        return await graphqlx.run_from_raw(r.raw, r.scheme)
    if not r.url.strip():
        raise HTTPException(400, "give a URL or paste a raw request")
    if not scope.in_scope(r.url):
        return {"error": "Target is out of scope. Add it to scope first."}
    _note_tool("graphql", r.url)
    intro = await graphqlx.introspect(r.url, r.headers)
    pr = await graphqlx.probes(r.url, r.headers)
    return {"ok": intro.get("ok", False), "url": r.url, "schema": intro,
            "probes": pr}


# ------------------------------------------------------------- AI copilot
@app.get("/api/ai/config")
async def ai_config_get():
    cfg = aiclient.config()
    cfg["api_key"] = "***" if cfg["api_key"] else ""
    return cfg


class AIConfigReq(BaseModel):
    base_url: str
    api_key: str = ""
    model: str


@app.post("/api/ai/config")
async def ai_config_set(r: AIConfigReq):
    base = r.base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise HTTPException(400, "base_url must be an http(s) URL")
    key = r.api_key.strip()
    if key == "***":                       # keep the stored key
        key = aiclient.config()["api_key"]
    out = aiclient.set_config(base, key, r.model)
    out["api_key"] = "***" if out["api_key"] else ""
    return out


class AIHistoryReq(BaseModel):
    history_id: int


def _hist_pair(hid: int):
    row = connect_db().execute(
        "SELECT req_headers, req_body, resp_headers, resp_body FROM history "
        "WHERE id=?", (hid,)).fetchone()
    if not row:
        raise HTTPException(404, "history item not found")
    return (row["req_headers"] or "", (row["req_body"] or b"").decode(
                "utf-8", "replace"),
            row["resp_headers"] or "",
            (row["resp_body"] or b"").decode("utf-8", "replace"))


@app.post("/api/ai/explain")
async def ai_explain(r: AIHistoryReq):
    rq, rb, rs, sb = _hist_pair(r.history_id)
    try:
        return {"answer": await aiclient.explain_request(rq, rb, rs, sb)}
    except aiclient.AIError as e:
        raise HTTPException(503, str(e))  # D7: the optional AI backend is
        # unavailable/unconfigured — that is a service-availability condition,
        # not "bad gateway" (nothing was proxied). Same for all three AI routes.


@app.post("/api/ai/payloads")
async def ai_payloads(r: AIHistoryReq):
    rq, rb, _, _ = _hist_pair(r.history_id)
    try:
        return {"answer": await aiclient.suggest_payloads(rq, rb)}
    except aiclient.AIError as e:
        raise HTTPException(503, str(e))  # D7: the optional AI backend is
        # unavailable/unconfigured — that is a service-availability condition,
        # not "bad gateway" (nothing was proxied). Same for all three AI routes.


@app.post("/api/ai/summarize")
async def ai_summarize():
    rows = connect_db().execute(
        "SELECT severity, title, detail FROM issues ORDER BY id DESC "
        "LIMIT 300").fetchall()
    if not rows:
        return {"answer": "No issues recorded yet — nothing to summarise."}
    try:
        return {"answer": await aiclient.summarize_issues(
            [dict(x) for x in rows])}
    except aiclient.AIError as e:
        raise HTTPException(503, str(e))  # D7: the optional AI backend is
        # unavailable/unconfigured — that is a service-availability condition,
        # not "bad gateway" (nothing was proxied). Same for all three AI routes.


# --------------------------------------------------------- QR onboarding
@app.get("/api/qr/onboard.png")
async def qr_onboard():
    """One QR: scan on the phone → opens the onboarding page (cert + proxy)."""
    import io
    import qrcode
    host = request_host_for_qr()
    url = f"http://{host}/onboard"
    img = qrcode.make(url, box_size=6, border=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png",
                    headers={"Cache-Control": "no-store"})


def request_host_for_qr() -> str:
    """LAN-visible host:port so the phone can reach this console."""
    from .oob import lan_ip
    return f"{lan_ip()}:{os.environ.get('MYPROXY_API_PORT', '8000')}"


@app.get("/api/qr/cert")
async def qr_cert():
    """Download the mitmproxy CA so the phone can trust intercepted TLS."""
    path = os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem")
    if not os.path.isfile(path):
        raise HTTPException(404, "CA not found — start the proxy once to "
                                 "generate it (~/.mitmproxy)")
    with open(path, "rb") as fh:
        data = fh.read()
    return Response(data, media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition":
                             'attachment; filename="myproxy-ca.pem"'})


_ONBOARD_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>myproxy — connect your phone</title>
<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:24px auto;padding:0 16px;line-height:1.55;color:#111}
code{background:#f2f2f2;padding:2px 6px;border-radius:4px}ol li{margin:10px 0}
.btn{display:inline-block;padding:10px 18px;background:#0a0f1a;color:#3dd6d0;border-radius:8px;text-decoration:none;font-weight:600}</style>
</head><body><h2>📲 Connect this phone to myproxy</h2>
<ol>
<li><a class="btn" href="/api/qr/cert">Download CA certificate</a> then install it:
<i>Settings ▸ General ▸ VPN &amp; Device Management (iOS)</i> or
<i>Settings ▸ Security ▸ Install from storage (Android)</i>.</li>
<li>Trust it: iOS ▸ <i>Settings ▸ About ▸ Certificate Trust Settings</i>; Android usually warns — accept for testing.</li>
<li>Set the Wi-Fi proxy to <b>Manual</b>:<br>Server <code>%(host)s</code> &nbsp; Port <code>%(port)s</code></li>
<li>Open a site — requests appear live in your myproxy console.</li>
</ol><p style="color:#777">Proxy: <code>%(host)s:%(port)s</code> · test only what you may test.</p>
</body></html>"""


@app.get("/onboard")
async def onboard_page():
    host = request_host_for_qr()
    ip, _, port = host.partition(":")
    return Response(_ONBOARD_PAGE % {"host": ip, "port": port},
                    media_type="text/html",
                    headers={"Cache-Control": "no-store"})


# ------------------------------------------------------- Race conditions
RACES: dict[str, dict] = {}


class RaceReq(BaseModel):
    raw: str
    scheme: str = "https"
    count: int = 20
    groups: int = 1
    use_jar: bool = False


@app.post("/api/race/start")
async def race_start(r: RaceReq):
    try:
        _, url, _, _ = repeater.parse_raw(r.raw, r.scheme)
    except repeater.RequestParseError as e:
        raise HTTPException(400, f"bad request template: {e}")
    if not scope.in_scope(url):
        return {"error": "Target is out of scope. Add it to scope first."}
    _note_tool("race", url)
    rid = f"r{int(time.time() * 1000)}-{len(RACES) + 1}"
    cancel = asyncio.Event()
    core = _core()

    def on_result(row):
        core.broadcast({"type": "race", "race": rid, "row": row})

    async def runner():
        try:
            out = await race.run_attack(
                r.raw, r.scheme, max(2, min(r.count, 200)),
                max(1, min(r.groups, 20)), on_result=on_result,
                cancel=cancel,
                cookie_header=_jar_cookie_for(r.raw) if r.use_jar else None)
            RACES[rid].update(done=True, **{k: out.get(k) for k in
                                            ("rows", "summary", "error")})
            core.broadcast({"type": "race_done", "race": rid,
                            "summary": out.get("summary")})
        except Exception as e:
            RACES[rid].update(done=True, rows=[], error=str(e))
            core.broadcast({"type": "race_done", "race": rid,
                            "summary": {"error": str(e)}})

    RACES[rid] = {"task": asyncio.create_task(runner()), "cancel": cancel,
                  "rows": [], "done": False, "started": time.time()}
    while len(RACES) > 20:
        old = min(RACES, key=lambda k: RACES[k]["started"])
        if not RACES[old]["done"]:
            break
        del RACES[old]
    return _job_ack("race", rid)


@app.get("/api/race/{rid}")
async def race_status(rid: str):
    s = RACES.get(rid)
    if not s:
        raise HTTPException(404, "unknown race attack")
    return {"done": s["done"], "rows": s.get("rows", []),
            "summary": s.get("summary"), "error": s.get("error")}


@app.post("/api/race/{rid}/stop")
async def race_stop(rid: str):
    s = RACES.get(rid)
    if not s:
        raise HTTPException(404, "unknown race attack")
    s["cancel"].set()
    return {"ok": True}


# ------------------------------------------------------ WebSocket fuzzing
WSFUZZS: dict[str, dict] = {}


class WSFuzzReq(BaseModel):
    url: str
    payloads: list[str] = []
    template: str = "{p}"
    wait: float = 1.0
    per_socket: int = 20


@app.post("/api/wsfuzz/start")
async def wsfuzz_start(r: WSFuzzReq):
    url = r.url.strip()
    if not url.lower().startswith(("ws://", "wss://")):
        raise HTTPException(400, "URL must start with ws:// or wss://")
    wid = f"w{int(time.time() * 1000)}-{len(WSFUZZS) + 1}"
    _note_tool("wsfuzz", url)
    cancel = asyncio.Event()
    core = _core()

    def on_result(row):
        core.broadcast({"type": "wsfuzz", "fuzz": wid, "row": row})

    async def runner():
        try:
            out = await wsfuzz.run_fuzz(url, r.payloads or None,
                                        max(0.2, min(r.wait, 10.0)),
                                        max(1, min(r.per_socket, 50)),
                                        on_result, cancel, r.template or "{p}")
            WSFUZZS[wid].update(done=True, rows=out.get("rows", []),
                                summary=out.get("summary"),
                                error=out.get("error"))
            core.broadcast({"type": "wsfuzz_done", "fuzz": wid,
                            "summary": out.get("summary")})
        except Exception as e:
            WSFUZZS[wid].update(done=True, rows=[], error=str(e))
            core.broadcast({"type": "wsfuzz_done", "fuzz": wid,
                            "summary": {"error": str(e)}})

    WSFUZZS[wid] = {"task": asyncio.create_task(runner()), "cancel": cancel,
                    "rows": [], "done": False, "started": time.time()}
    return _job_ack("fuzz", wid)


@app.get("/api/wsfuzz/{wid}")
async def wsfuzz_status(wid: str):
    s = WSFUZZS.get(wid)
    if not s:
        raise HTTPException(404, "unknown fuzz run")
    return {"done": s["done"], "rows": s.get("rows", []),
            "summary": s.get("summary"), "error": s.get("error")}


@app.post("/api/wsfuzz/{wid}/stop")
async def wsfuzz_stop(wid: str):
    s = WSFUZZS.get(wid)
    if not s:
        raise HTTPException(404, "unknown fuzz run")
    s["cancel"].set()
    return {"ok": True}


# -------------------------------------------------- SARIF + drop-in checks
def _note_tool(tool: str, url: str):
    """record tool coverage against open missions. NEVER breaks a run —
    the checklist is secondary to the actual testing."""
    try:
        missions.note_tool(tool, safe.host_of(url or ""))
    except Exception:
        pass


@app.get("/api/report.sarif")
async def report_sarif():
    return Response(sarif.sarif_from_db(), media_type="application/json",
                    headers={"Content-Disposition":
                             'attachment; filename="myproxy.sarif"'})


@app.get("/api/checks")
async def checks_list():
    return checks.summary()


@app.post("/api/checks/reload")
async def checks_reload():
    out = checks.load()
    _core().broadcast({"type": "checks"})
    return out


# ======================================================== Evidence Era
# The verification layer: vault, docket, scoreboard, missions, grants,
# exports. Security posture unchanged from the rest of the API: same
# middleware (host/origin/token/rate), parameterised SQL, bounded inputs.

# ---------------------------------------------------------------- Vault
@app.get("/api/vault/summary")
async def vault_summary():
    return vault.summary()


@app.get("/api/vault/head")
async def vault_head():
    """the chain's tail anchor — the (seq, hash) a third party
    pins OUTSIDE the attacked copy so tail deletion becomes detectable."""
    return vault.head()


@app.get("/api/vault/records")
async def vault_records(limit: int = 100, since: int = 0, type: str = ""):
    return vault.records(limit=limit, since=since, rec_type=type)


@app.post("/api/vault/verify")
async def vault_verify():
    return vault.verify_chain()


@app.get("/api/vault/export")
async def vault_export():
    ex = vault.export_excerpt()
    return Response(json.dumps(ex, indent=2, ensure_ascii=False),
                    media_type="application/json",
                    headers={"Content-Disposition":
                             'attachment; filename="myproxy-evidence.json"'})


class WipeReq(BaseModel):
    confirm: str = ""


@app.post("/api/vault/wipe")
async def vault_wipe(e: WipeReq):
    """Explicit, deliberate evidence destruction (tests + fresh starts).
    requires the literal confirmation word AND the API
    token (which is ON by default now) — a blind POST can no longer erase
    the ledger."""
    if e.confirm != "DESTROY":
        raise HTTPException(
            400, "wipe refused: send {\"confirm\": \"DESTROY\"} — "
                 "evidence destruction must never be accidental")
    db.clear_evidence()
    vault.reset_key_cache()
    # D5 correct (2026-11-19): ensure_genesis() wrote a genesis (the vault table is
    # empty right after the wipe) and the explicit record() below wrote a
    # SECOND one — every wipe left two genesis rows. Keep only the explicit,
    # noted one.
    vault.record("genesis", {"note": "vault wiped via authenticated request",
                             "wiped_at": time.time()})
    return {"ok": True}


# ---------------------------------------------------------------- Docket
@app.get("/api/docket")
async def docket_list():
    return docket.entries()


@app.get("/api/docket/{fp}")
async def docket_entry(fp: str):
    e = docket.get(fp)
    if not e:
        raise HTTPException(404, "unknown fingerprint")
    return {"entry": e, "samples": docket.samples_for(fp),
            "verifications": docket.verification_history(fp)}


class DocketState(BaseModel):
    state: str
    note: str = Field("", max_length=500)


@app.post("/api/docket/{fp}/state")
async def docket_set_state(fp: str, e: DocketState):
    try:
        return docket.set_state(fp, e.state, e.note)
    except docket.DocketError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/docket/{fp}/confirm")
async def docket_confirm(fp: str):
    try:
        return docket.confirm(fp)
    except docket.DocketError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/docket/{fp}/deny")
async def docket_deny(fp: str):
    try:
        return docket.deny(fp)
    except docket.DocketError as ex:
        raise HTTPException(400, str(ex))


class VerifyReq(BaseModel):
    through_proxy: str = ""


@app.post("/api/docket/{fp}/verify")
async def docket_verify(fp: str, e: VerifyReq | None = None):
    """Replay the recorded interaction and write a signed verdict."""
    try:
        return await docket.verify_now(
            fp, through_proxy=(e.through_proxy if e else "") or None)
    except (docket.DocketError, safe.SafeViolation) as ex:
        raise HTTPException(400, str(ex))


class VerifyImport(BaseModel):
    results: list[dict] = Field(..., max_length=200)


@app.post("/api/verify/import")
async def verify_import(e: VerifyImport):
    """External verifiers (the exported bundle's verify.py --post) report in.
    the API token — ON by default now — gates this route;
    fingerprints must be well-formed hex so a forger cannot spray garbage
    into the signed ledger."""
    import re as _re
    results = e.results if isinstance(e.results, list) else []
    clean = [r for r in results
             if isinstance(r, dict) and _re.fullmatch(r"[0-9a-f]{16}",
                                                      str(r.get("fp", "")))]
    if len(clean) != len(results):
        raise HTTPException(400, "rejected: fingerprint must be 16 hex chars "
                                 "— no garbage enters the evidence ledger")
    return export_ci.import_results(clean)


# ------------------------------------------------------------- Scoreboard
@app.get("/api/scoreboard")
async def scoreboard_rows():
    return scoreboard.rows()


# --------------------------------------------------------------- Missions
class MissionReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    include: list[str] = Field(..., min_length=1, max_length=20)


@app.get("/api/missions")
async def missions_list():
    return missions.list_missions()


@app.post("/api/missions")
async def missions_create(m: MissionReq):
    try:
        return missions.create(m.name, m.include)
    except missions.MissionError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/missions/{mid}/close")
async def missions_close(mid: int):
    try:
        return missions.close(mid)
    except missions.MissionError as ex:
        raise HTTPException(400, str(ex))


@app.delete("/api/missions/{mid}")
async def missions_delete(mid: int):
    return {"ok": missions.delete(mid)}


@app.get("/api/missions/tools")
async def mission_tools():
    return missions.TOOLS


# ----------------------------------------------------------------- Grants
class GrantReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    host: str = Field(..., min_length=1, max_length=200)
    port: int | None = Field(None, ge=1, le=65535)
    path_prefix: str = Field("/", max_length=300)
    methods: list[str] = Field(["GET"], max_length=7)
    ttl_min: int = Field(60, ge=1, le=43200)
    rate_min: int = Field(60, ge=1, le=10000)
    budget_kb: int = Field(2048, ge=1, le=10485760)
    max_uses: int = Field(200, ge=1, le=100000)
    session: str = Field("", max_length=8000)
    harm_budget: int = Field(0, ge=0, le=100000000)


# ------------------------------------------------------------- TELOS
# Signed intent contracts + the instruction firewall. The operator declares
# what an agent may do; the proxy enforces the declaration on the wire. All
# inputs bounded like the rest of the API; the signature is the authority.
class ContractReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    host: str = Field(..., min_length=1, max_length=200)
    port: int | None = Field(None, ge=1, le=65535)
    path_prefix: str = Field("/", max_length=300)
    intent: str = Field("", max_length=2000)
    require_intent: bool = False
    action: str = Field("flag", max_length=10)
    # None = the whole detector library; an EXPLICIT [] is refused by the
    # module (a contract that scans nothing would be silent authority).
    #  battery A3: default_factory=list undermined that refusal — the
    # API must pass the operator's LIST through, not launder it to None.
    detectors: list[str] | None = Field(None, max_length=20)
    max_body_kb: int = Field(64, ge=1, le=2048)
    bind_grant_id: int | None = Field(None, ge=1)


@app.get("/api/telos/detectors")
async def telos_detectors():
    """The shape library — what the firewall can see, honestly named."""
    return [{"name": n, "description": _DETECTOR_DOCS.get(n, "")}
            for n in telos.detector_names()]


_DETECTOR_DOCS = {
    "prompt_override": "text that tries to cancel or replace the agent's "
                       "operating instructions",
    "prompt_leak": "demands to reveal system prompts or hidden rules",
    "role_injection": "chat-template role tags (im_start, [INST], ###system)",
    "tool_spoof": "forged tool/function-call shapes that try to trigger "
                  "agent actions",
    "exfil_directive": "directives to send data/cookies/credentials to an "
                       "external URL, incl. known webhook/exfil hosts",
    "hidden_directive": "hidden form inputs (the classic HTML smuggling "
                        "channel)",
    "zero_width_suspicion": "invisible-character runs used to smuggle text "
                            "past humans",
}


@app.get("/api/telos/contracts")
async def telos_contracts_list():
    return telos.list_contracts()


@app.post("/api/telos/contracts")
async def telos_contracts_create(c: ContractReq):
    try:
        return telos.create_contract(
            c.name, c.host, c.port, c.path_prefix, c.intent,
            require_intent=c.require_intent, action=c.action,
            detectors=c.detectors, max_body_kb=c.max_body_kb,
            bind_grant_id=c.bind_grant_id)
    except telos.ContractError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/telos/contracts/{cid}/revoke")
async def telos_contracts_revoke(cid: int):
    if not telos.revoke_contract(cid):
        raise HTTPException(404, "unknown contract")
    return {"ok": True}


@app.get("/api/telos/hits")
async def telos_hits(limit: int = 100):
    """Recent firewall decisions (hits + refusals), newest first."""
    return vault.records(limit=max(1, min(int(limit), 500)),
                         rec_type="firewall_hit")


@app.get("/api/telos/checkpoints")
async def telos_checkpoints():
    return ledger.checkpoints()


@app.post("/api/vault/checkpoint")
async def vault_checkpoint():
    """sign a continuity checkpoint NOW (ledger head + interaction
    root), cosigned by the checkpoint key. Returns the checkpoint."""
    try:
        return ledger.create_checkpoint()
    except ledger.CheckpointError as ex:
        raise HTTPException(400, str(ex))


@app.get("/api/grants")
async def grants_list():
    return grants.list_grants()


@app.post("/api/grants")
async def grants_create(g: GrantReq):
    try:
        out = grants.create_grant(
            g.name, g.host, g.path_prefix, g.methods, g.ttl_min, g.rate_min,
            g.budget_kb, g.max_uses, g.session or None, port=g.port,
            harm_budget=g.harm_budget)
    except grants.GrantError as ex:
        raise HTTPException(400, str(ex))
    return out


@app.post("/api/grants/{gid}/revoke")
async def grants_revoke(gid: int):
    if not grants.revoke(gid):
        raise HTTPException(404, "unknown grant")
    return {"ok": True}


# ---------------------------------------------------------------- Exports
@app.get("/api/export/bundle")
async def export_bundle(fps: str = ""):
    """The verification bundle: pytest + verifier + watchdog + evidence."""
    fps_l = [f.strip() for f in (fps or "").split(",") if f.strip()] or None
    specs = export_ci.build_specs(fps_l)
    if not specs:
        raise HTTPException(400, "nothing to export — confirm findings on "
                                 "the docket first")
    # a ledger that shrank since the last export is a
    # tamper signature — refuse loudly instead of signing the truncated
    # state (the  self-heal attack).
    try:
        blob, manifest = export_ci.build_bundle(specs)
    except export_ci.ExportRefused as ex:
        raise HTTPException(409, str(ex))
    return Response(
        blob, media_type="application/zip",
        headers={"Content-Disposition":
                 'attachment; filename="myproxy-verify-bundle.zip"',
                 "X-Myproxy-Manifest": json.dumps(manifest)})


@app.post("/api/export/preview")
async def export_preview():
    specs = export_ci.build_specs()
    return {"specs": len(specs),
            "hosts": sorted({s["host"] for s in specs}),
            "by_severity": _count_by(
                [s["severity"] for s in specs], "High Medium Low Info")}


def _count_by(items: list[str], order: str) -> dict:
    out = {}
    for k in order.split():
        out[k] = sum(1 for x in items if x == k)
    return out


# ------------------------------------------------------------ Time travel
@app.get("/api/timetravel")
async def timetravel(host: str = "", path: str = "", limit: int = 200):
    """One endpoint, every recorded visit — the basis for change review:
    status/length/body-hash over time, plus which parameters appeared."""
    if not host:
        raise HTTPException(400, "host is required")
    limit = max(1, min(limit, 500))
    d = connect_db()
    rows = d.execute(
        "SELECT id, ts, method, status, mime, length, duration_ms, url, "
        "req_headers, resp_body FROM history "
        "WHERE host = ? AND path = ? AND status > 0 ORDER BY ts DESC LIMIT ?",
        (host, path, limit)).fetchall()
    out = []
    prev_sha = None
    for r in rows:
        body = r["resp_body"] or b""
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        sha = hashlib.sha256(body).hexdigest()[:16]
        params = []
        try:
            u = urlsplit(r["url"] or "")
            params = sorted(p.split("=", 1)[0] for p in u.query.split("&")
                            if p)
        except Exception:
            params = []
        out.append({"id": r["id"], "ts": r["ts"], "method": r["method"],
                    "status": r["status"], "mime": r["mime"],
                    "length": r["length"], "duration_ms": r["duration_ms"],
                    "body_sha": sha, "changed": prev_sha is not None
                    and sha != prev_sha, "params": params})
        prev_sha = sha
    return {"host": host, "path": path, "visits": out}


@app.get("/api/timetravel/hosts")
async def timetravel_hosts():
    d = connect_db()
    rows = d.execute(
        "SELECT host, path, COUNT(*) AS visits, MAX(ts) AS last_seen "
        "FROM history WHERE status > 0 GROUP BY host, path "
        "HAVING COUNT(*) >= 2 ORDER BY last_seen DESC LIMIT 500").fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------ Agent
# F1 MCP-aware enforcement, F2 semantic scorer, F3+F4 stream firewall,
# F5 stored-XSS crawler, F8 contract templates, F9 harm dashboard,
# F10 retention, F12 QUIC posture. All bounded, all evidenced.

class McpCheckReq(BaseModel):
    agent: str = Field("*", max_length=80)
    tool: str = Field(..., min_length=1, max_length=120)
    arguments: dict = Field(default_factory=dict)
    host: str = Field("", max_length=200)


class SemanticReq(BaseModel):
    text: str = Field(..., max_length=100000)


class StoredXssReq(BaseModel):
    history_id: int
    scheme: str = "https"
    delay: float = Field(0.15, ge=0.0, le=5.0)


class TemplateReq(BaseModel):
    host: str = Field(..., min_length=1, max_length=200)
    port: int | None = Field(None, ge=1, le=65535)
    path_prefix: str = Field("/", max_length=300)


@app.get("/api/mcp/manifest")
async def mcp_manifest_get():
    m = mcp.get_manifest()
    return {"enabled": mcp.enabled(), "mode": m.get("mode"),
            "agents": m.get("agents", {}), "receipts": "GET /api/mcp/receipts"}


@app.post("/api/mcp/manifest")
async def mcp_manifest_set(manifest: dict):
    try:
        return mcp.set_manifest(manifest)
    except mcp.ManifestError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/mcp/check")
async def mcp_check(r: McpCheckReq):
    """Dry-run: what WOULD the manifest decide for this tool call?"""
    return mcp.evaluate(r.agent, r.tool, r.arguments, r.host)


@app.post("/api/mcp/disable")
async def mcp_disable():
    """Remove the manifest — zero interference, recorded in the vault."""
    return mcp.disable()


@app.get("/api/mcp/receipts")
async def mcp_receipts(limit: int = 200):
    return mcp.receipts(limit)


@app.post("/api/semantic/score")
async def semantic_score(r: SemanticReq):
    """Similarity score against the injection anchor library (triage hint,
    never a verdict by itself)."""
    return semantic.score(r.text)


@app.get("/api/semantic/status")
async def semantic_status():
    return {"anchors": len(semantic.ANCHORS),
            "families": sorted({f for f, _t in semantic.ANCHORS}),
            "dim": semantic.DIM, "ngram": semantic.NGRAM,
            "role": "triage hint + measured bench (scripts/semantic_bench.py); "
                    "enforcement stays with the shape library + contracts"}


@app.get("/api/streamscan/status")
async def streamscan_status():
    """F3+F4: streaming firewall posture (mode, window, live scanners)."""
    return streamscan.status() | {
        "env": "MYPROXY_STREAM_SCAN=off|monitor|enforce (default monitor)"}


@app.get("/api/quic/posture")
async def quic_posture():
    """F12: the documented QUIC/HTTP-3 posture + OS firewall commands."""
    return quic.posture()


@app.get("/api/harm/summary")
async def harm_summary():
    """F9: per-agent (grant) harm metering dashboard data."""
    return harm.dashboard()


@app.get("/api/harm/series")
async def harm_series(grant_id: int | None = None, limit: int = 400):
    """F9: the harm time series (accruals + trips) for charting."""
    return harm.series(grant_id, limit)


@app.get("/api/retention")
async def retention_get():
    """F10: effective retention limits + current footprint."""
    lim = retention.limits()
    d = connect_db()
    rows = d.execute("SELECT COUNT(*) AS n FROM history").fetchone()["n"]
    return lim | {"history_rows": rows, "db_bytes": retention.db_bytes(),
                  "note": "vault/docket/grants are never pruned (evidence layer)"}


@app.post("/api/retention/run")
async def retention_run(max_rows: int = 0, max_mb: float = 0):
    """F10: prune now (defaults: the env-configured limits)."""
    out = retention.prune_now(max_rows or None, max_mb or None)
    core = _core()
    try:
        core.broadcast({"type": "history"})
    except Exception:
        pass
    return out


@app.get("/api/telos/contracts/templates")
async def telos_template_list():
    """F8: one-click authority profiles."""
    return telos.template_specs()


@app.post("/api/telos/contracts/template/{name}")
async def telos_template_create(name: str, t: TemplateReq):
    try:
        return telos.create_from_template(name, t.host, t.port, t.path_prefix)
    except telos.ContractError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/storedxss/start")
async def storedxss_start(r: StoredXssReq):
    """F5form-discovery + POST-back stored-XSS crawl of ONE page."""
    row = connect_db().execute(
        "SELECT url, req_headers FROM history WHERE id=?",
        (r.history_id,)).fetchone()
    if not row:
        raise HTTPException(404, "history item not found")
    url = row["url"]
    if not scope.in_scope(url):
        return {"error": "Target is out of scope. Add it to scope first."}
    _note_tool("storedxss", url)
    raw = (row["req_headers"] or "") + "\n"
    scan_id = f"sx{int(time.time() * 1000)}-{len(SCANS) + 1}"
    cancel = asyncio.Event()
    core = _core()

    def on_result(finding):
        core.broadcast({"type": "scan", "scan": scan_id, "finding": finding})

    async def runner():
        try:
            findings = await storedxss.run_storedxss(
                raw, scheme=urlsplit(url).scheme or r.scheme,
                send=_scan_send(), on_result=on_result, cancel=cancel,
                delay=r.delay)
            if findings:
                db.save_issues(r.history_id, [
                    {"severity": f["severity"], "title": f["title"],
                     "detail": f"[{f['probe']}] {f['detail']}"}
                    for f in findings])
            SCANS[scan_id].update(done=True, findings=findings,
                                  summary={"count": len(findings)})
            core.broadcast({"type": "scan_done", "scan": scan_id,
                            "summary": {"count": len(findings)}})
        except Exception as e:
            SCANS[scan_id].update(done=True, findings=[], error=str(e))
            core.broadcast({"type": "scan_done", "scan": scan_id,
                            "summary": {"error": str(e)}})

    def _scan_send():
        """Plain send for the stored-XSS crawl (session cookies ride along
        from the captured request's headers, which run_storedxss reuses)."""
        client = httpx.AsyncClient(verify=False, timeout=20,
                                   follow_redirects=False)

        async def send(meth, u2, hh, b2):
            return await client.request(meth, u2, headers=dict(hh or {}),
                                        content=b2.encode() if b2 else None)

        return send

    SCANS[scan_id] = {"task": asyncio.create_task(runner()), "cancel": cancel,
                      "findings": [], "done": False, "started": time.time(),
                      "history_id": r.history_id}
    return _job_ack("storedxss", scan_id)


# Serve the console UI. Mounted last so /api/* and /ws take precedence.
# the root route reads index.html and injects the per-install API token
# so the console keeps working with token mode ON (the default now). The
# response is no-store so the token never sits in a cache or bfcache.
_FRONTEND = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "frontend")


@app.get("/", include_in_schema=False)
async def console_index():
    idx = os.path.join(_FRONTEND, "index.html")
    if not os.path.isfile(idx):
        return PlainTextResponse("console missing", status_code=404)
    with open(idx, encoding="utf-8") as f:
        html = f.read()
    token = API_TOKEN if API_TOKEN else ""
    # only inject tokens that cannot break out of the <script> tag.
    # Auto tokens are urlsafe base64 and always match; a fixed MYPROXY_TOKEN
    # with web-hostile characters (</script>, quotes) would otherwise be an
    # XSS-by-env in the operator's own console — refuse to inject instead.
    inject = ""
    if re.fullmatch(r"[A-Za-z0-9_\-]{8,128}", token):
        inject = ("<script>window.__MPX_TOKEN="
                  + json.dumps(token) + ";</script>")
    elif token:
        logging.getLogger(__name__).warning(
            "MYPROXY_TOKEN contains characters unusable for console "
            "injection — the console cannot authenticate; use only "
            "[A-Za-z0-9_-]{8,128}")
    html = html.replace("</head>", inject + "</head>", 1)
    return Response(html, media_type="text/html; charset=utf-8",
                    headers={"Cache-Control": "no-store, max-age=0",
                             "X-Robots-Tag": "noindex"})


@app.get("/healthz", include_in_schema=False)
async def healthz():
    """liveness probe for Docker/orchestrators. Deliberately OUTSIDE
    /api/ (no token needed) and returns only what a probe needs — ok flag
    and the version, nothing about traffic, vault, or config."""
    return {"ok": True, "version": _MPX_VERSION}


if os.path.isdir(_FRONTEND):
    app.mount("/", StaticFiles(directory=_FRONTEND, html=True), name="console")


async def serve(host="127.0.0.1", port=8000):
    """Run uvicorn inside the existing asyncio loop (called from main.py)."""
    import uvicorn
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    await uvicorn.Server(config).serve()
