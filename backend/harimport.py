"""
HAR import — bring traffic from ANY tool into myproxy's History.

Chrome DevTools, Firefox, Burp, ZAP, Caido, mitmproxy (`mitmdump -w +` --no
actually `mitmproxy --save` then `mitmdump --flow-detail`... or simply its
built-in HAR export), Safari, curl-impersonate wrappers — they all write
HAR (HTTP Archive, the W3C .har JSON). Burp makes you *pay* to correlate
outside traffic; here it is one paste or one file drop:

  * every entry becomes a first-class history row — searchable (FTS),
    right-clickable (Send to Repeater / Intruder / IDOR), exportable,
  * base64-encoded bodies (postData.encoding / content.encoding) decode,
  * the original timestamp and duration survive (sorting by time tells
    the real story of the imported session),
  * rows are tagged `har-import` so you can tell imported traffic from
    live captures at a glance.

Nothing is replayed against any target — import is purely local parsing.
"""
import base64
import json
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import db

TAG = "har-import"
MAX_ENTRIES = 5000          # one console import — keep writes snappy
MAX_BODY = 2_000_000        # per-body cap (2 MB decoded)


def _decode_b64(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=False)
    except Exception:
        return text.encode("utf-8", "replace")


def _body(entry_obj: dict, key: str) -> bytes:
    """request.postData / response.content → bytes (honours base64)."""
    part = entry_obj.get(key) or {}
    text = part.get("text")
    if text is None:
        if key == "postData" and part.get("params"):
            # params-only bodies (no raw text): rebuild as form encoding
            pairs = [(p.get("name", ""), p.get("value", ""))
                     for p in part["params"]]
            return "&".join(f"{n}={v}" for n, v in pairs).encode()
        return b""
    if (part.get("encoding") or "").lower() == "base64":
        return _decode_b64(text)
    return text.encode("utf-8", "replace")


def _epoch(iso: str) -> float:
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (ValueError, TypeError, OverflowError):
        return time.time()


def _headers_text(items, request_line: str = "") -> str:
    lines = [f"{h.get('name', '')}: {h.get('value', '')}"
             for h in (items or []) if isinstance(h, dict)]
    out = (request_line + "\n" if request_line else "") + "\n".join(lines)
    return out[:100_000]


def parse_entry(entry: dict) -> dict | None:
    """One HAR entry → normalized flow dict, or None to skip."""
    if not isinstance(entry, dict):
        return None
    req = entry.get("request") or {}
    resp = entry.get("response") or {}
    url = (req.get("url") or "").strip()
    method = (req.get("method") or "GET").upper()
    if not url or "://" not in url:
        return None
    try:
        u = urlsplit(url)
    except ValueError:
        return None
    if not u.netloc:
        return None

    status = 0
    try:
        status = int(resp.get("status") or 0)
    except (TypeError, ValueError):
        status = 0

    http_version = req.get("httpVersion") or "HTTP/1.1"
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    req_line = f"{method} {path} {http_version}"

    content = resp.get("content") or {}
    mime = (content.get("mimeType") or "").split(";")[0].strip()

    return {
        "ts": _epoch(entry.get("startedDateTime") or ""),
        "method": method,
        "scheme": (u.scheme or "http").lower(),
        "host": u.hostname or "",
        "port": u.port or (443 if u.scheme == "https" else 80),
        "path": path[:2000],
        "url": url[:2000],
        "status": status,
        "mime": mime,
        "req_headers": _headers_text(req.get("headers"), req_line),
        "req_body": _body(req, "postData")[:MAX_BODY],
        "resp_headers": _headers_text(resp.get("headers")),
        "resp_body": _body({"postData": content}, "postData")[:MAX_BODY],
        "duration_ms": int(entry.get("time") or 0),
    }


def import_har(har: dict) -> dict:
    """Import a parsed HAR document into history. Returns stats."""
    if not isinstance(har, dict):
        return {"error": "HAR must be a JSON object", "imported": 0}
    entries = (har.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        return {"error": "no log.entries[] — is this a .har file?",
                "imported": 0}

    imported = skipped = 0
    errors: list[str] = []
    tags = json.dumps({"source": TAG})
    for i, entry in enumerate(entries[:MAX_ENTRIES]):
        try:
            flow = parse_entry(entry)
        except Exception as e:                       # one bad entry ≠ abort
            errors.append(f"entry {i}: {e}")
            continue
        if flow is None:
            skipped += 1
            continue
        db.save_raw_flow(**flow, tags=tags)
        imported += 1

    return {"entries": len(entries), "imported": imported,
            "skipped": skipped, "capped": len(entries) > MAX_ENTRIES,
            "errors": errors[:10]}
