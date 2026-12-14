"""
Out-of-band interaction listener — a self-hosted, tiny "Collaborator".

Blind vulnerabilities (SSRF, XXE, blind SQLi with file reads, password-reset
poisoning) never show their effects in your proxy — the target server makes a
SECOND connection to an attacker URL. Burp answers that need with
Collaborator (Pro-only; self-hosting is Enterprise-only). We answer it with a
few dozen lines and zero external services:

  * Generate a unique token:      mpx7f3a91c0d2b4
  * Hand the tester payload URLs:  http://<lan-ip>:<port>/<token>
  * The target app fetches that URL while you watch; the HTTP listener
    records every interaction (method, path, remote ip, Host header) into
    SQLite and pushes it to every open console over the shared WebSocket.
  * Unknown-path requests are recorded too — an app that appends its own
    path to your URL still proves the interaction happened.

The listener is HTTP/1.1 only, one request per connection, and never sends
anything anywhere. LAN use only.
"""
import asyncio
import logging
import os
import secrets
import time

from . import db

log = logging.getLogger("myproxy.oob")

PORT = int(os.environ.get("MYPROXY_OOB_PORT", "9999"))
TOKEN_LEN = 12
MAX_TOKENS = 500

_state = {
    "server": None,          # asyncio.Server
    "host": "127.0.0.1",
    "port": PORT,
    "tokens": {},            # token -> created_ts (capped)
    "hits_seen": 0,
    "auto_issued": 0,        # callbacks that became Issues
}
_notified: set = set()


# ------------------------------------------------------------------ helpers
def lan_ip() -> str:
    """Best-effort LAN address (no packet is actually sent)."""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def status() -> dict:
    return {"running": _state["server"] is not None,
            "host": _state["host"], "port": _state["port"],
            "lan_ip": lan_ip() if _state["server"] else _state["host"],
            "tokens": len(_state["tokens"]), "hits": _state["hits_seen"],
            "auto_issued": _state["auto_issued"]}


def new_token(origin: dict | None = None,
              history_id: int | None = None) -> dict:
    """Mint a token and return the ready-to-paste payload URLs.

    `origin` records WHERE the payload was planted — kind, label,
    url, param — so every callback can be attributed back to the exact
    request/template that fired it. Manual mints default to auto_issue
    False (you are watching anyway); machine origins default to True so
    a callback becomes an Issue (and thus a webhook/SARIF row) by itself.
    """
    tok = "mpx" + secrets.token_hex(TOKEN_LEN)[:TOKEN_LEN]
    _state["tokens"][tok] = time.time()
    while len(_state["tokens"]) > MAX_TOKENS:
        oldest = min(_state["tokens"], key=_state["tokens"].get)
        _state["tokens"].pop(oldest)
    if origin:
        origin = dict(origin)
        origin.setdefault("kind", "manual")
        origin.setdefault("label", "")
        origin.setdefault("auto_issue",
                          origin["kind"] in ("scan", "nuclei", "idor",
                                             "cli"))
        try:
            db.save_oob_origin(tok, origin, history_id)
        except Exception:                     # correlation must not block
            pass
    # Payload host: MYPROXY_OOB_HOST wins (lab use — a local SSRF target can
    # only reach 127.0.0.1, while lan_ip() may return an unroutable interface
    # address, losing callbacks SILENTLY), else the LAN address.
    ip = (os.environ.get("MYPROXY_OOB_HOST", "").strip()
          or (lan_ip() if _state["server"] else _state["host"]))
    base = f"{ip}:{_state['port']}"
    return {"token": tok,
            "url": f"http://{base}/{tok}",
            "header_url": f"{tok}.oob",   # bare domain — paste into a Host header
            "urls": [f"http://{base}/{tok}",
                     f"http://{base}/x?u=http://{base}/{tok}"],
            "origin": origin}


def tokens() -> list:
    now = time.time()
    return [{"token": t, "age_s": int(now - ts)} for t, ts in
            sorted(_state["tokens"].items(), key=lambda kv: -kv[1])[:MAX_TOKENS]]


def matches(tok: str) -> bool:
    return tok in _state["tokens"]


# ------------------------------------------------------------------ server
async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        raw = await asyncio.wait_for(reader.read(8192), timeout=10)
    except (asyncio.TimeoutError, ConnectionError):
        writer.close()
        return
    try:
        head = raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        # "GET /tok HTTP/1.1" — take the TARGET between the spaces; keeping
        # everything after the first space glued the protocol
        # version onto the path, so a top-level payload like /mpxXXXX
        # extracted the token "mpxXXXX HTTP/1.1" and never matched.
        parts = head.split(" ")
        method = parts[0] if parts else "?"
        path = parts[1] if len(parts) > 1 else "/"
        remote = writer.get_extra_info("peername")
        remote = f"{remote[0]}:{remote[1]}" if remote else "?"
        hosthdr = ""
        for line in raw.split(b"\r\n")[1:20]:
            if line.lower().startswith(b"host:"):
                # cap attacker-controlled fields before they enter
                # the evidence store (hosthdr/path are LAN-writable).
                hosthdr = line.decode("latin-1", "replace")[:200]
                break
        path = (path or "/").split("?")[0][:300]
        tok = path.strip("/").split("/")[0]
        note = "known token" if tok in _state["tokens"] else "unknown token/path"
        if not tok.startswith("mpx") and tok:
            note += " (token not in prefix form)"
        db.save_oob_hit(tok, remote, method, path, hosthdr, note)
        _state["hits_seen"] += 1
        log.info("OOB hit: %s %s from %s (%s)", method, path, remote, note)
        _auto_issue(tok, remote, method, path, hosthdr)
        # answer HTTP so fetch()-based SSRF considers the request successful
        body = b"ok"
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                     b"Content-Length: 2\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
    except Exception as e:                    # a malformed probe must not kill us
        log.warning("OOB handler error: %s", e)
    finally:
        try:
            writer.close()
        except Exception:
            pass


def _auto_issue(tok: str, remote: str, method: str, path: str,
                hosthdr: str):
    """Callback → Issue: when the token was planted ON a
    captured request (origin.auto_issue) the callback itself becomes a
    finding attached to that request's history row — visible in Issues,
    the report, SARIF, and webhooks. Origins without a history row (e.g.
    per-template Nuclei payloads) correlate in the OOB tab only — an
    issue without a request would be invisible noise."""
    try:
        rec = db.get_oob_origin(tok)
        if not rec:
            return
        origin = rec.get("origin") or {}
        if not origin.get("auto_issue"):
            return
        if tok in _notified:
            return                      # one finding per payload, not per hit
        _notified.add(tok)
        if len(_notified) > 500:        # bounded memory
            _notified.clear()
        label = origin.get("label") or origin.get("kind", "payload")
        where = origin.get("url", "")
        hid = rec.get("history_id")
        if not hid:
            return                      # no request row → correlate, don't issue
        detail = (f"Payload origin: {label}"
                  + (f" — planted in {where}" if where else "")
                  + f"\nCallback: {method} {path} from {remote}"
                  + (f" (Host: {hosthdr})" if hosthdr else "")
                  + "\nThe target made a SECOND connection to our "
                    "listener — the classic out-of-band proof (blind SSRF, "
                    "XXE, smuggling beacon). Confirm what the callback "
                    "proves for this class before reporting.")
        db.save_issues(hid, [{
            "severity": origin.get("severity", "High"),
            "title": f"OOB callback: {label}",
            "detail": detail}])
        _state["auto_issued"] += 1
    except Exception as e:                    # attribution must not kill us
        log.warning("oob auto-issue failed: %s", e)


async def start(host: str | None = None, port: int = PORT):
    """Start the listener on the shared event loop. Safe to call twice."""
    # the OOB listener is blind-bug EVIDENCE — a LAN
    # socket can forge callbacks into it. Default bind is now LOOPBACK;
    # set MYPROXY_OOB_HOST=0.0.0.0 explicitly when the target runs on
    # another machine (documented in HOW_TO_RUN.md).
    host = host or os.environ.get("MYPROXY_OOB_HOST", "127.0.0.1")
    if _state["server"] is not None:
        return status()
    _state["server"] = await asyncio.start_server(_handle, host, port)
    _state["host"], _state["port"] = host, port
    # port 0 = "any free port" — report the REAL bound port back
    try:
        _state["port"] = _state["server"].sockets[0].getsockname()[1]
    except (IndexError, OSError, AttributeError):
        pass
    log.info("OOB listener on %s:%s", host, _state["port"])
    return status()


async def stop():
    if _state["server"] is not None:
        _state["server"].close()
        await _state["server"].wait_closed()
        _state["server"] = None
    return status()
