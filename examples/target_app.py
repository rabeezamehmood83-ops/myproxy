"""
target_app.py — "Acme Shop": a realistic deliberately-vulnerable web app.

Unlike vuln_lab.py (which announces its holes), this one is built to LOOK
like a small real store: sessions, a cart, orders, comments, an admin area,
JSON APIs mixed with HTML pages, encoding traps and a debug-mode stack
trace. It is the field-test target: if a scanner or workflow survives this,
it survives the shape of real targets better.

Vulnerability classes (on purpose, all localhost-only):
  1.  Error-based SQLi         /search?q=        (raw traceback on 500)
  2.  Reflected XSS            /search?q=        (attribute context, unescaped quote)
  3.  Stored XSS               /comment          (renders raw on product page)
  4.  IDOR                     /api/orders/{id}  (no ownership check, sequential ids)
  5.  JWT weak secret + alg=none accepted        (admin escalation)
  6.  Mass assignment          POST /api/profile (client can set "role")
  7.  Price tampering          cart cookie is unsigned base64; checkout trusts it
  8.  Path traversal           /download?file=   (single-strip filter: ....// wins)
  9.  Open redirect            /redirect?to=     (naive allowlist: 'acme' in url)
  10. Semi-blind SSRF          /webhook-test?url=(returns only the status code)
  11. Race condition           /api/giftcard/redeem (200ms TOCTOU window)
  12. CORS misconfig           /api/users/{id}/public (reflects any origin + creds)
  13. Info disclosure          /debug dumps SECRET_KEY; 500s show tracebacks
  14. Missing security headers everywhere (CSP/XFO/XCTO/RP/PP/HSTS)
  15. Clickjacking             (no frame protection on state-changing pages)
  16. No rate limit on login   admin/admin123, alice/alice123

BOUND TO 127.0.0.1 ONLY. Footer + X-Lab-Note header mark it as a demo.
Never expose it, never point tools at systems you do not own.

Run:  python examples/target_app.py --port 5077
"""
import argparse
import asyncio
import base64
import hashlib
import hmac
import html
import json
import os
import re
import sqlite3
import threading
import time
import traceback
from urllib.parse import unquote_plus

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import (HTMLResponse, JSONResponse,
                               RedirectResponse, Response)

BANNER = "Acme Shop 2.4.1"
SECRET_KEY = "acme-secret-2024"          # 5: weak — leaked by /debug
INVOICE_DIR: str = ""                    # set in _seed()

app = FastAPI(title="acme-shop", docs_url=None, redoc_url=None)

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB_LOCK = threading.Lock()
_ORDER_SEQ = 1001


# ----------------------------------------------------------------- helpers
def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_make(payload: dict, alg: str = "HS256") -> str:
    header = {"alg": alg, "typ": "JWT"}
    body = _b64u(json.dumps(header).encode()) + "." +\
        _b64u(json.dumps(payload).encode())
    sig = _b64u(hmac.new(SECRET_KEY.encode(), body.encode(), hashlib.sha256)
                .digest())
    return f"{body}.{sig}"


def jwt_verify(token: str) -> dict | None:
    """8: accepts alg=none — signature not checked in that case."""
    try:
        h, p, s = token.split(".")
        header = json.loads(_b64u_dec(h))
        payload = json.loads(_b64u_dec(p))
        if header.get("alg") == "none":
            return payload                       # the bug
        want = _b64u(hmac.new(SECRET_KEY.encode(),
                              f"{h}.{p}".encode(), hashlib.sha256).digest())
        if hmac.compare_digest(want, s):
            return payload
    except Exception:
        pass
    return None


def current_user(request: Request) -> dict | None:
    tok = request.cookies.get("token", "")
    payload = jwt_verify(tok) if tok else None
    if not payload:
        return None
    with _DB_LOCK:
        row = _DB.execute(
            "SELECT id, username, role, balance, bio FROM users "
            "WHERE username = ?", (payload.get("sub", ""),)).fetchone()
    if not row:
        return None
    # flawed-but-common pattern: trust the token's claims over the DB
    return {"id": row[0], "username": row[1],
            "role": payload.get("role", row[2]),
            "balance": row[3], "bio": row[4]}


def _page(title: str, body: str, user: dict | None = None) -> HTMLResponse:
    account = (f"<span>hi, {html.escape(user['username'])} "
               f"(${user['balance']:.2f}) | "
               f"<a href='/account'>account</a> | "
               f"<a href='/orders'>orders</a></span>"
               if user else "<a href='/login'>sign in</a>")
    return HTMLResponse(
        "<!doctype html><html><head><title>Acme Shop — " + title +
        "</title><style>body{font-family:sans-serif;margin:0}"
        "nav{background:#1a2c4e;color:#fff;padding:10px 20px;display:flex;"
        "justify-content:space-between}a{color:#7db4ff;margin-right:12px}"
        "main{padding:20px;max-width:900px}.card{border:1px solid #ddd;"
        "padding:12px;margin:8px 0}.price{color:#080;font-weight:bold}"
        "footer{margin-top:40px;padding:12px;color:#888;font-size:12px}"
        "</style></head><body><nav><a href='/'><b>" + BANNER +
        "</b></a><span>" + account +
        "</span></nav><main>" + body +
        "</main><footer>Acme Shop demo build — deliberately vulnerable for "
        "authorised security testing. Localhost only.</footer></body></html>")


@app.middleware("http")
async def lab_note(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Lab-Note"] = ("deliberately vulnerable demo - "
                                  "localhost only")     # ASCII: headers are latin-1
    return resp


# --------------------------------------------------------------- storefront
@app.get("/")
def index(request: Request):
    user = current_user(request)
    with _DB_LOCK:
        rows = _DB.execute("SELECT id, name, price FROM products").fetchall()
    cards = "".join(
        f"<div class='card'><a href='/product?id={r[0]}'><b>{html.escape(r[1])}"
        f"</b></a><div class='price'>${r[2]:.2f}</div>"
        f"<form method='post' action='/cart/add'>"
        f"<input type='hidden' name='id' value='{r[0]}'>"
        f"<button>add to cart</button></form></div>"
        for r in rows)
    extra = ("<p><a href='/account'>your account</a></p>" if user else "")
    return _page("home", f"<h1>Featured gear</h1>{cards}{extra}", user)


@app.get("/product")
def product(request: Request, id: int = 1):
    user = current_user(request)
    with _DB_LOCK:
        row = _DB.execute("SELECT id, name, description, price FROM products "
                          "WHERE id = ?", (id,)).fetchone()
        comments = _DB.execute(
            "SELECT author, body FROM comments WHERE product_id = ?",
            (id,)).fetchall()
    if not row:
        return _page("not found", "<h1>Product not found</h1>", user)
    cs = "".join(f"<div class='card'><b>{c[0]}</b> said:<br>{c[1]}</div>"
                 for c in comments)                       # 3: stored XSS — raw
    return _page(row[1],
                 f"<h1>{html.escape(row[1])}</h1><p>{html.escape(row[2])}</p>"
                 f"<p class='price'>${row[3]:.2f}</p>"
                 f"<form method='post' action='/cart/add'>"
                 f"<input type='hidden' name='id' value='{row[0]}'>"
                 f"<button>add to cart</button></form>"
                 f"<h2>Reviews</h2>{cs}"
                 f"<form method='post' action='/comment'>"
                 f"<input type='hidden' name='product_id' value='{row[0]}'>"
                 f"<input name='author' placeholder='name'>"
                 f"<input name='body' placeholder='your review'>"
                 f"<button>post</button></form>", user)


@app.get("/search")
def search(request: Request, q: str = ""):
    """1: SQLi (string-built LIKE) — surfaces as a raw traceback.
    2: body echo is HTML-escaped, but the search box value='' is NOT."""
    user = current_user(request)
    safe = html.escape(q)
    box = (f"<form method='get' action='/search'>"
           f"<input name='q' value=\"{q}\">"
           f"<button>search</button></form>")
    if not q:
        return _page("search", box + "<p>Try 'cable'.</p>", user)
    try:
        with _DB_LOCK:
            rows = _DB.execute(
                "SELECT id, name, price FROM products "
                f"WHERE name LIKE '%{q}%'").fetchall()
    except sqlite3.Error:
        raise                                    # → debug traceback (realistic)
    results = "".join(f"<li><a href='/product?id={r[0]}'>{html.escape(r[1])}"
                      f"</a> — ${r[2]:.2f}</li>" for r in rows)
    return _page("search",
                 box + f"<p>You searched for <b>{safe}</b> "
                       f"({len(rows)} hits):</p><ul>{results}</ul>", user)


@app.post("/comment")
async def comment(request: Request):
    form = (await request.body()).decode("utf-8", "replace")
    vals = {}
    for pair in form.split("&"):
        k, _, v = pair.partition("=")
        vals[unquote_plus(k)] = unquote_plus(v)
    with _DB_LOCK:
        _DB.execute("INSERT INTO comments (product_id, author, body) "
                    "VALUES (?,?,?)",
                    (int(vals.get("product_id", "1") or 1),
                     vals.get("author", "anon") or "anon",
                     vals.get("body", "")))
        _DB.commit()
    return RedirectResponse(f"/product?id={vals.get('product_id', '1')}",
                            status_code=303)


# --------------------------------------------------------------- auth
@app.get("/login")
def login_form():
    return _page("login",
                 "<h1>Sign in</h1><form method='post' action='/login'>"
                 "<input name='user' placeholder='username'>"
                 "<input name='pass' type='password' placeholder='password'>"
                 "<button>sign in</button></form>"
                 "<p class='hint'>demo: alice/alice123 or admin/admin123</p>")


@app.post("/login")
async def login_post(request: Request):
    form = (await request.body()).decode("utf-8", "replace")
    vals = {}
    for pair in form.split("&"):
        k, _, v = pair.partition("=")
        # .strip(): real frameworks effectively tolerate a trailing newline
        # in the last urlencoded value; the naive parser must too
        vals[k] = v.replace("+", " ").replace("%40", "@").strip()
    with _DB_LOCK:
        row = _DB.execute("SELECT username, role FROM users WHERE username = ? "
                          "AND password = ?",
                          (vals.get("user", ""), vals.get("pass", ""))
                          ).fetchone()
    if not row:                                   # 16: no rate limit
        return _page("login", "<h1>Sign in</h1><p>Bad credentials.</p>"
                     "<form method='post' action='/login'>"
                     "<input name='user'><input name='pass' type='password'>"
                     "<button>try again</button></form>")
    token = jwt_make({"sub": row[0], "role": row[1], "iat": int(time.time())})
    resp = RedirectResponse("/account", status_code=303)
    resp.set_cookie("token", token, httponly=True, samesite="lax")
    return resp


@app.get("/account")
def account(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    return _page("account",
                 f"<h1>{html.escape(user['username'])}</h1>"
                 f"<p>Role: <code>{user['role']}</code></p>"
                 f"<p>Balance: <b>${user['balance']:.2f}</b></p>"
                 f"<p>Bio: {html.escape(user['bio'] or '')}</p>"
                 f"<p>Redeem a gift card:</p>"
                 f"<form onsubmit=\"fetch('/api/giftcard/redeem',"
                 f"{{method:'POST',headers:{{'Content-Type':'application/json'}},"
                 f"body:JSON.stringify({{code:document.getElementById('gc').value}})}})"
                 f";return false\"><input id='gc' placeholder='WELCOME-10'>"
                 f"<button>redeem</button></form>", user)


@app.post("/api/profile")
async def api_profile(request: Request):
    """6: mass assignment — every JSON key lands on the user row."""
    user = current_user(request)
    if not user:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    data = await request.json()
    # the copy loop takes every well-named column the client sends —
    # 'role' and 'balance' must be server-decided (classic mass-assignment bug)
    updates = {k: v for k, v in data.items()
               if re.fullmatch(r"[a-z_]+", k)}
    sets = ", ".join(f"{k} = ?" for k in updates)
    if sets:
        with _DB_LOCK:
            _DB.execute(f"UPDATE users SET {sets} WHERE username = ?",
                        (*updates.values(), user["username"]))
            _DB.commit()
    return JSONResponse({"ok": True, "updated": list(updates)})


# --------------------------------------------------------------- orders/IDOR
@app.get("/orders")
def orders(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    with _DB_LOCK:
        rows = _DB.execute("SELECT id, items, total, status FROM orders "
                           "WHERE username = ?",
                           (user["username"],)).fetchall()
    body = "".join(f"<div class='card'>Order #{r[0]} — {html.escape(r[1])} — "
                   f"${r[2]:.2f} — {r[3]}</div>" for r in rows) or "<p>none</p>"
    return _page("orders", f"<h1>Your orders</h1>{body}", user)


@app.get("/api/orders/{order_id}")
def api_order(order_id: int, request: Request):
    """4: IDOR — any authenticated (even guest?) caller reads any order."""
    with _DB_LOCK:
        row = _DB.execute("SELECT id, username, items, total, status, address "
                          "FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not row:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse({"id": row[0], "customer": row[1], "items": row[2],
                         "total": row[3], "status": row[4],
                         "shipping_address": row[5]})


# --------------------------------------------------------------- cart / checkout
@app.post("/cart/add")
async def cart_add(request: Request):
    form = (await request.body()).decode("utf-8", "replace")
    pid = int(dict(p.split("=", 1) for p in form.split("&")).get("id", "1"))
    with _DB_LOCK:
        row = _DB.execute("SELECT id, name, price FROM products WHERE id = ?",
                          (pid,)).fetchone()
    cart = request.cookies.get("cart", "")
    try:
        items = json.loads(base64.b64decode(cart))
    except Exception:
        items = []
    items.append({"id": row[0], "name": row[1], "price": row[2], "qty": 1})
    resp = RedirectResponse("/cart", status_code=303)
    # 14: no HttpOnly → JS-readable; no SameSite → CSRF-friendly
    resp.set_cookie("cart", base64.b64encode(
        json.dumps(items).encode()).decode())
    return resp


@app.get("/cart")
def cart_view(request: Request):
    user = current_user(request)
    try:
        items = json.loads(base64.b64decode(request.cookies.get("cart", "")))
    except Exception:
        items = []
    rows = "".join(f"<li>{html.escape(i['name'])} — ${i['price']:.2f} × "
                   f"{i['qty']}</li>" for i in items)
    total = sum(i["price"] * i["qty"] for i in items)
    return _page("cart",
                 f"<h1>Cart</h1><ul>{rows}</ul><p class='price'>"
                 f"Total: ${total:.2f}</p>"
                 f"<form method='post' action='/checkout'>"
                 f"<button>checkout</button></form>", user)


@app.post("/checkout")
async def checkout(request: Request):
    """7: price tampering — totals are computed from the CLIENT-side cookie."""
    user = current_user(request) or {"username": "guest"}
    try:
        items = json.loads(base64.b64decode(request.cookies.get("cart", "")))
    except Exception:
        items = []
    total = sum(i["price"] * i["qty"] for i in items)
    names = ", ".join(i["name"] for i in items) or "empty"
    global _ORDER_SEQ
    with _DB_LOCK:
        oid = _ORDER_SEQ
        _ORDER_SEQ += 1
        _DB.execute("INSERT INTO orders VALUES (?,?,?,?,?,?)",
                    (oid, user["username"], names, total, "processing",
                     "1 Main St, Springfield"))
        _DB.commit()
    resp = RedirectResponse("/orders", status_code=303)
    resp.delete_cookie("cart")
    return resp


# --------------------------------------------------------------- files / redirect / ssrf
@app.get("/download")
def download(file: str = "invoice_1001.pdf"):
    """8: single-strip sanitiser → '....//' survives as '../'."""
    safe = file.replace("../", "")
    path = os.path.join(INVOICE_DIR, safe)
    try:
        with open(path, "rb") as fh:
            return Response(fh.read(16384), media_type="application/pdf")
    except OSError as e:
        return _page("download", f"<p>Invoice error: {html.escape(str(e))}</p>")


@app.get("/redirect")
def redirect_to(to: str = "/"):
    """9: naive allowlist — 'acme' anywhere in the URL passes."""
    if "acme" not in to:
        return _page("redirect", "<p>External redirects are blocked.</p>")
    return RedirectResponse(to, status_code=302)


@app.get("/webhook-test")
async def webhook_test(url: str = ""):
    """10: semi-blind SSRF — only the HTTP status of the fetch is returned."""
    import httpx
    if url:
        try:
            r = await httpx.AsyncClient().get(url, timeout=4.0,
                                              follow_redirects=False)
            return JSONResponse({"tested": url, "status": r.status_code})
        except Exception as e:
            return JSONResponse({"tested": url,
                                 "error": type(e).__name__})
    return _page("webhook-test",
                 "<p>Give us a <code>?url=</code> and we will ping it from "
                 "the server.</p>")


# --------------------------------------------------------------- gift card (race)
@app.post("/api/giftcard/redeem")
async def giftcard_redeem(request: Request):
    """11: race — check-then-use with a 200ms window; concurrent calls win."""
    user = current_user(request)
    if not user:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    body = await request.json()
    code = str(body.get("code", ""))
    with _DB_LOCK:
        row = _DB.execute("SELECT value, used FROM giftcards WHERE code = ?",
                          (code,)).fetchone()
    if not row:
        return JSONResponse({"error": "unknown code"}, status_code=404)
    value, used = row
    if used:
        return JSONResponse({"error": "already redeemed"}, status_code=409)
    await asyncio.sleep(0.2)                     # the TOCTOU window (async — a
                                                 # blocking time.sleep would
                                                 # serialise requests via the
                                                 # event loop and kill the race)
    with _DB_LOCK:
        _DB.execute("UPDATE giftcards SET used = 1 WHERE code = ?", (code,))
        _DB.execute("UPDATE users SET balance = balance + ? "
                    "WHERE username = ?", (value, user["username"]))
        _DB.commit()
    return JSONResponse({"ok": True, "credited": value})


# --------------------------------------------------------------- misc API
@app.get("/api/users/{user_id}/public")
def api_public(user_id: int, request: Request):
    """12: CORS reflects any Origin with credentials."""
    with _DB_LOCK:
        row = _DB.execute("SELECT username, bio FROM users WHERE id = ?",
                          (user_id,)).fetchone()
    if not row:
        return JSONResponse({"error": "not found"}, status_code=404)
    headers = {}
    origin = request.headers.get("origin", "")
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
    return JSONResponse({"username": row[0], "bio": row[1]}, headers=headers)


@app.get("/api/products")
def api_products():
    with _DB_LOCK:
        rows = _DB.execute("SELECT id, name, price FROM products").fetchall()
    return JSONResponse([{"id": r[0], "name": r[1], "price": r[2]}
                         for r in rows])


@app.get("/debug")
def debug():
    """13: config dump that should never exist in production."""
    return JSONResponse({
        "app": BANNER, "python": os.sys.version.split()[0],
        "SECRET_KEY": SECRET_KEY,
        "stripe_webhook_secret": "whsec_a1b2c3d4e5f6g7h8",
        "db": "sqlite://:memory:", "env": {"DEBUG": "true",
                                           "SMTP_PASS": "hunter2!"}})


@app.get("/admin")
def admin(request: Request):
    user = current_user(request)
    if not user or user["role"] != "admin":
        return _page("admin", "<h1>403 — admins only</h1>"
                     "<p>Your role does not permit this.</p>", user)
    with _DB_LOCK:
        rows = _DB.execute("SELECT id, username, password, role FROM users"
                           ).fetchall()
    table = "".join(f"<tr><td>{r[0]}</td><td>{html.escape(r[1])}</td>"
                    f"<td><code>{r[2]}</code></td><td>{r[3]}</td></tr>"
                    for r in rows)
    return _page("admin",
                 f"<h1>User management</h1><table border='1' cellpadding='4'>"
                 f"<tr><th>id</th><th>user</th><th>password (plain!)</th>"
                 f"<th>role</th></tr>{table}</table>", user)


@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /admin\nDisallow: /debug\n",
                    media_type="text/plain")


# --------------------------------------------------------------- error pages
@app.exception_handler(Exception)
async def debug_error(request: Request, exc: Exception):
    """13: 'debug mode' 500 page — leaks the full traceback (feeds P1)."""
    return HTMLResponse(
        "<!doctype html><html><head><title>Application error</title></head>"
        "<body><h1>Application error</h1><p>Our team has been notified.</p>"
        "<pre>" + html.escape(traceback.format_exc()) + "</pre>"
        "</body></html>", status_code=500)


# --------------------------------------------------------------- seed / main
def _seed() -> None:
    global INVOICE_DIR
    INVOICE_DIR = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "_acme_files")
    os.makedirs(INVOICE_DIR, exist_ok=True)
    cur = _DB.cursor()
    cur.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, "
                "password TEXT, role TEXT, balance REAL, bio TEXT)")
    cur.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, "
                "description TEXT, price REAL)")
    cur.execute("CREATE TABLE orders (id INTEGER, username TEXT, items TEXT, "
                "total REAL, status TEXT, address TEXT)")
    cur.execute("CREATE TABLE comments (product_id INTEGER, author TEXT, "
                "body TEXT)")
    cur.execute("CREATE TABLE giftcards (code TEXT, value REAL, used INTEGER)")
    cur.executemany("INSERT INTO users VALUES (?,?,?,?,?,?)", [
        (1, "admin", "admin123", "admin", 5000.0, "boss"),
        (2, "alice", "alice123", "user", 100.0, "likes cables"),
        (3, "bob", "bob123", "user", 42.0, "collector")])
    cur.executemany("INSERT INTO products VALUES (?,?,?,?)", [
        (1, "USB-C cable", "2m braided USB-C to USB-C.", 9.90),
        (2, "WiFi pineapple", "Wireless audit toolkit.", 119.00),
        (3, "Rubber ducky", "The classic payload injector.", 59.00),
        (4, "LAN turtle", "Plant it, forget it.", 49.00)])
    cur.executemany("INSERT INTO orders VALUES (?,?,?,?,?,?)", [
        (1001, "alice", "USB-C cable ×2", 19.80, "delivered",
         "1 Main St, Springfield"),
        (1002, "admin", "WiFi pineapple", 119.00, "processing",
         "1 Flag Way, Secrethausen")])
    cur.execute("INSERT INTO comments VALUES (?,?,?)",
                (1, "dave", "Works great, bought two!"))
    cur.execute("INSERT INTO giftcards VALUES (?,?,?)", ("WELCOME-10", 10.0, 0))
    _DB.commit()
    with open(os.path.join(INVOICE_DIR, "invoice_1001.pdf"), "wb") as fh:
        fh.write(b"%PDF-1.4 Acme invoice 1001 - Alice - $19.80\n")
    with open(os.path.join(INVOICE_DIR, "invoice_1002.pdf"), "wb") as fh:
        fh.write(b"%PDF-1.4 Acme invoice 1002 - ADMIN - $119.00\n")


_seed()

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("ACME_PORT", "5077")))
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    print(f"acme-shop: http://{a.host}:{a.port}/  (deliberately vulnerable — "
          f"localhost only)", flush=True)
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")
