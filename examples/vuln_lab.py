"""
vuln_lab.py — a deliberately vulnerable demo app for myproxy.

WHAT IT IS FOR
  * CI demo target:   .github/workflows/myproxy-sarif.yml scans it so the
    pipeline produces REAL findings end-to-end (SQLi, traversal, XSS, open
    redirect, CORS, Host-header reflection) and uploads SARIF.
  * Blind-SSRF lab:   /fetch, /fetch-append and /fetch-header are blind
    sinks — they make the server-side request, disclose nothing about it,
    and therefore only the OOB (Collaborator-style) listener can see the
    callback. Point them at your myproxy OOB payload URL.

BOUND TO 127.0.0.1 ONLY. Every page carries the banner: this app is
vulnerable ON PURPOSE. Never expose it beyond localhost, never point
tools at systems you do not own.

Run:   python examples/vuln_lab.py --port 5055
"""
import argparse
import asyncio
import os
import secrets
import socket
import sqlite3
import tempfile
import threading

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import (HTMLResponse, JSONResponse,
                               RedirectResponse, Response)
from urllib.parse import unquote_plus

BANNER = ("DELIBERATELY VULNERABLE LAB &mdash; authorized testing only. "
          "Bound to 127.0.0.1. Do not expose.")

app = FastAPI(title="myproxy vuln_lab", docs_url=None, redoc_url=None)
client = httpx.AsyncClient(follow_redirects=False)

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB_LOCK = threading.Lock()
LAB_FILES = tempfile.mkdtemp(prefix="mpx-lab-files-")
_SESSION = secrets.token_hex(8)     # per-boot valid session value


def _seed() -> None:
    cur = _DB.cursor()
    cur.execute("CREATE TABLE items (id INTEGER, name TEXT, price REAL)")
    cur.executemany("INSERT INTO items VALUES (?,?,?)",
                    [(1, "usb-c cable", 9.9), (2, "wifi pineapple", 119.0),
                     (3, "rubber ducky", 59.0)])
    _DB.commit()
    with open(os.path.join(LAB_FILES, "notes.txt"), "w") as fh:
        fh.write("lab notes: nothing sensitive here\n")
    with open(os.path.join(LAB_FILES, "readme.txt"), "w") as fh:
        fh.write("the download endpoint reads any file you ask it to\n")


_seed()


def _page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        "<html><head><title>{t}</title></head><body>"
        "<div style='background:#fee;border:1px solid #c33;padding:6px'>"
        "{b}</div><h1>{t}</h1>{body}"
        "<p><a href='/'>lab index</a></p></body></html>"
        .format(t=title, b=BANNER, body=body))


@app.get("/")
def index():
    links = [("/item?id=1&file=notes.txt&q=hello&url=/done",
              "kitchen-sink page (SQLi / traversal / reflection / redirect)"),
             ("/go?url=https://example.com/", "redirector"),
             ("/files/", "files (directory listing)"),
             ("/api/echo?name=demo", "echo API (CORS)"),
             ("/header-demo", "Host-header demo"),
             ("/login", "login form (admin/admin → session cookie)"),
             ("/admin?id=1", "auth-only panel — 401 without the session cookie"),
             ("/fetch?url=http://127.0.0.1:9999/YOUR_OOB_TOKEN",
              "blind SSRF sink — point at your OOB payload"),
             ("/fetch-append?url=http://127.0.0.1:9999/YOUR_OOB_TOKEN",
              "blind SSRF sink that appends its own path"),
             ("/fetch-header?host=YOUR_OOB_TOKEN.oob&to=127.0.0.1:9999",
              "blind SSRF sink, Host-header-only variant")]
    body = "<ul>" + "".join(
        f"<li><a href='{h}'>{h}</a> &mdash; {d}</li>" for h, d in links) + "</ul>"
    return _page("vuln_lab", body)


@app.get("/item")
def item(request: Request, id: str = "1", file: str = "", q: str = "",
         url: str = ""):
    # open redirect: fires only for external-looking URLs so the page keeps
    # working as a scan target for the other probes
    if url.startswith(("http://", "https://")):
        return RedirectResponse(url, status_code=302)
    parts = []
    # Host header lands verbatim in the body — cache/reset-poisoning hint
    host = request.headers.get("host", "127.0.0.1")
    parts.append(f"<p>Permanent link: <a href='http://{host}/item?id={id}'>"
                 f"http://{host}/item?id={id}</a></p>")
    if q:
        parts.append(f"<p>Search results for <b>{q}</b>:</p>")   # raw echo
    if file:
        path = os.path.join(LAB_FILES, file)                     # traversal
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                parts.append(f"<pre>{fh.read(4096)}</pre>")
        except OSError as e:
            parts.append(f"<p>Warning: fopen({file}): {e}</p>")
    # real SQLite query, deliberately built by string formatting
    try:
        with _DB_LOCK:
            row = _DB.execute(
                f"SELECT id, name, price FROM items WHERE id = {id}"
            ).fetchone()
        parts.append(f"<p>Item: {row}</p>")
    except sqlite3.Error as e:
        # rendered in the classic lab style so scanners recognise it
        parts.append(f"<p>Warning: SQLite3::prepare(): {e}</p>")
    return _page("item", "".join(parts))


@app.get("/go")
def go(url: str = "/"):
    return RedirectResponse(url, status_code=302)


@app.get("/files/")
def files():
    rows = "".join(
        f"<li><a href='/download?file={n}'>{n}</a></li>"
        for n in sorted(os.listdir(LAB_FILES)))
    return _page("files",
                 f"<h2>Directory listing for /files/</h2><ul>{rows}</ul>")


@app.get("/download")
def download(file: str = "notes.txt"):
    path = os.path.join(LAB_FILES, file)                        # traversal
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return Response(fh.read(8192), media_type="text/plain")
    except OSError as e:
        return _page("download", f"<p>Warning: fopen(): {e}</p>")


@app.get("/api/echo")
def echo(request: Request, name: str = ""):
    headers = {}
    origin = request.headers.get("origin", "")
    if origin:                              # reflects ANY origin, with creds
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
    return JSONResponse({"echo": name, "origin": origin}, headers=headers)


@app.get("/header-demo")
def header_demo(request: Request):
    host = request.headers.get("host", "127.0.0.1")
    proto = request.headers.get("x-forwarded-proto", "http")
    return _page("header-demo",
                 f"<p>Reset link sent to: http://{host}/reset?token=abc123</p>"
                 f"<p>Scheme: {proto}</p>")


# ------------------------------------------------------- login / auth-only
@app.get("/login")
def login_form():
    return _page("login", "<form method='post' action='/login'>"
                          "<input name='user' placeholder='user'>"
                          "<input name='pass' type='password' placeholder='pass'>"
                          "<button>sign in</button></form>")


@app.post("/login")
async def login_post(request: Request):
    """admin/admin → Set-Cookie session=<per-boot secret>. Everything else 401."""
    form = (await request.body()).decode("utf-8", "replace")
    pairs = {}
    for p in form.split("&"):
        if "=" in p:
            k, _, v = p.partition("=")
            pairs[unquote_plus(k)] = unquote_plus(v)
    if pairs.get("user") == "admin" and pairs.get("pass") == "admin":
        resp = JSONResponse({"ok": True, "user": "admin"})
        resp.set_cookie("session", _SESSION, httponly=True)
        return resp
    return JSONResponse({"ok": False, "error": "bad credentials"},
                        status_code=401)


@app.get("/admin")
def admin(request: Request, id: str = "1"):
    """Auth-only panel: 401 without the session cookie; SQLi-able once in."""
    if request.cookies.get("session") != _SESSION:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    try:
        with _DB_LOCK:
            row = _DB.execute(
                f"SELECT id, name, price FROM items WHERE id = {id}").fetchone()
        return _page("admin", f"<p>Welcome, admin. Item: {row}</p>"
                              f"<p>Panel version 1.2.3</p>")
    except sqlite3.Error as e:
        return _page("admin", f"<p>Warning: SQLite3::prepare(): {e}</p>")


# ------------------------------------------------------- blind SSRF sinks
@app.get("/fetch")
async def fetch(url: str = ""):
    """Blind sink: the server makes the request and discards EVERYTHING.
    The only way to know it happened is out-of-band."""
    if url:
        try:
            await client.get(url, timeout=4.0)
        except Exception:
            pass
    return JSONResponse({"status": "queued"}, status_code=202)


@app.get("/fetch-append")
async def fetch_append(url: str = ""):
    """Blind sink that appends its own path — proves OOB still catches the
    interaction even when the app mangles your URL."""
    if url:
        try:
            await client.get(url.rstrip("/") + "/admin/health", timeout=4.0)
        except Exception:
            pass
    return JSONResponse({"status": "queued"}, status_code=202)


@app.get("/fetch-header")
async def fetch_header(host: str = "", to: str = ""):
    """No-egress variant: the app connects somewhere you choose but sends
    YOUR value as the Host header (token arrives in `hosthdr` of the hit)."""
    if host and ":" in to:
        hp, _, port = to.rpartition(":")
        try:
            reader, writer = await asyncio.open_connection(hp, int(port))
            writer.write((f"GET / HTTP/1.1\r\nHost: {host}\r\n"
                          "User-Agent: vuln_lab\r\nConnection: close\r\n\r\n"
                          ).encode())
            await writer.drain()
            await reader.read(1024)
            writer.close()
        except Exception:
            pass
    return JSONResponse({"status": "queued"}, status_code=202)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("VULN_LAB_PORT", "5055")))
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    print(f"vuln_lab: http://{a.host}:{a.port}/  (deliberately vulnerable — "
          f"localhost only)", flush=True)
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")
