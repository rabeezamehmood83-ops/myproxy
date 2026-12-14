"""
Export captured requests as runnable commands/snippets.

One of the small daily frictions in Burp is turning a captured request into
something you can share or replay outside the tool. Here: one click.
"""
import re
import shlex
import time

_REQ_LINE = re.compile(r"^[A-Za-z]+\s+\S+\s+HTTP/", re.I)


def _split_req(headers: str):
    """Split stored request head into (request_line|None, header_lines).

    Since  the stored req_headers starts with the request line
    (e.g. 'POST /login HTTP/1.1'); older rows and hand-made input may not
    have it. Both forms are handled.
    """
    lines = (headers or "").split("\n")
    if lines and _REQ_LINE.match(lines[0]):
        return lines[0], "\n".join(lines[1:])
    return None, headers or ""


def _fmt_headers(headers: str) -> list[tuple[str, str]]:
    _, rest = _split_req(headers)
    out = []
    for line in rest.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            out.append((k.strip(), v.strip()))
    return out


def method_of(headers: str) -> str:
    req_line, _ = _split_req(headers)
    return req_line.split(" ")[0] if req_line else "GET"


def to_curl(method: str, url: str, headers: str, body: str) -> str:
    parts = ["curl", "-sk", "-X", method, shlex.quote(url)]
    for k, v in _fmt_headers(headers):
        if k.lower() in ("content-length", "host", "connection"):
            continue  # curl recomputes these
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    if body:
        parts += ["--data-raw", shlex.quote(body)]
    return " ".join(parts)


def to_python(method: str, url: str, headers: str, body: str) -> str:
    hdr = {k: v for k, v in _fmt_headers(headers)
           if k.lower() not in ("content-length", "host", "connection")}
    lines = [
        "import httpx",
        "",
        "r = httpx.request(",
        f"    {method!r},",
        f"    {url!r},",
        f"    headers={hdr!r},",
    ]
    if body:
        lines.append(f"    content={body!r},")
    lines += ["    verify=False,", "    timeout=30,", ")",
              "print(r.status_code, r.text)"]
    return "\n".join(lines)


def raw(method: str, url: str, headers: str, body: str) -> str:
    from urllib.parse import urlsplit
    sp = urlsplit(url)
    path = sp.path or "/"
    if sp.query:
        path += f"?{sp.query}"
    out = [f"{method} {path} HTTP/1.1", f"Host: {sp.netloc}"]
    out += [f"{k}: {v}" for k, v in _fmt_headers(headers)
            if k.lower() not in ("host", "connection", "content-length")]
    text = "\n".join(out)
    if body:
        text += f"\n\n{body}"
    return text + "\n"


FORMATS = {"curl": to_curl, "python": to_python, "raw": raw}


# ------------------------------------------------------------------- HAR 1.2
# Interoperability: HAR opens in Chrome DevTools, every load tester, Charles,
# Burp itself — one click gets a captured session out of myproxy.
def _har_headers(headers: str) -> list[dict]:
    _, rest = _split_req(headers)
    out = []
    for line in rest.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            out.append({"name": k.strip(), "value": v.strip()})
    return out


def _har_entry(r) -> dict:
    """Convert one history row (sqlite3.Row or dict) to a HAR entry."""
    from urllib.parse import urlsplit
    sp = urlsplit(r["url"] or "")
    qs = []
    for pair in (sp.query or "").split("&"):
        if "=" in pair:
            k, _, v = pair.partition("=")
            qs.append({"name": k, "value": v})
    req_body = (r["req_body"] or b"")
    resp_body = (r["resp_body"] or b"")
    ts = r["ts"] or 0
    started = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(ts))
    status = r["status"] or 0
    mime = r["mime"] or ""
    entry = {
        "startedDateTime": started,
        "time": r["duration_ms"] or 0,
        "_myproxyId": r["id"],
        "request": {
            "method": method_of(r["req_headers"]) if r["req_headers"] else r["method"],
            "url": r["url"],
            "httpVersion": "HTTP/1.1",
            "headers": _har_headers(r["req_headers"] or ""),
            "queryString": qs,
            "cookies": [],
            "headersSize": len((r["req_headers"] or "").encode()),
            "bodySize": len(req_body),
            "postData": ({"mimeType": mime or "application/octet-stream",
                          "text": req_body.decode("utf-8", "replace")}
                         if req_body else None),
        },
        "response": {
            "status": status,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "headers": _har_headers(r["resp_headers"] or ""),
            "cookies": [],
            "content": {"size": len(resp_body),
                        "mimeType": mime,
                        "text": resp_body.decode("utf-8", "replace")},
            "redirectURL": "",
            "headersSize": len((r["resp_headers"] or "").encode()),
            "bodySize": len(resp_body),
        },
        "cache": {},
        "timings": {"send": 0, "wait": r["duration_ms"] or 0, "receive": 0},
    }
    if status == 0 and r["error"]:
        entry["response"]["content"]["text"] = f"ERROR: {r['error']}"
        entry["_myproxyError"] = r["error"]
    return entry


def to_har(rows: list) -> dict:
    """Build a complete HAR 1.2 document from history rows."""
    entries = sorted((_har_entry(r) for r in rows), key=lambda e: e["startedDateTime"])
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "myproxy", "version": "3.0"},
            "entries": entries,
        }
    }


def csv_safe(v):
    """Neutralize CSV formula injection (red-team , , CWE-1236).

    Target-controlled strings (paths, URLs, errors, payloads) routinely
    contain Excel/DDE trigger characters — a captured path like
    /echo?q==HYPERLINK(...) or a payload =cmd|' /C calc'!A0 executes when a
    report CSV is opened in a spreadsheet. Any string cell that starts with
    = + - @ TAB or CR is prefixed with an apostrophe, which spreadsheets
    render as literal text.

    's battery proved the spreadsheets
    that DO evaluate ignore leading whitespace — yet csv_safe only looked at
    the FIRST character, so ` =1+1` (space-led) sailed through raw. LibreOffice
    stored every whitespace-led form as text in the  probe, so the live
    impact is hardening-grade; defusing anyway costs nothing and closes the
    gap for evaluators stricter about whitespace."""
    if isinstance(v, str):
        # first char raw: tab/CR-led formulas evaluate in Excel (OWASP) —
        # they were triggers in  and stay triggers here
        if v[:1] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + v
        # whitespace-led forms too ( gap)
        # NOTE: no "-" in this strip set — a range written as \u2000-\u200f
        # would put the HYPHEN itself in the strip set and un-defuse "-2+…"
        #.
        lead = v.lstrip(" \t\r\n\x0b\x0c\u00a0\u2000\u2001\u2002\u2003"
                        "\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
                        "\u2028\u2029\u202f\u205f\u3000\ufeff")
        if lead[:1] in ("=", "+", "-", "@"):
            return "'" + v
    return v


def to_csv(rows: list) -> str:
    """Flat CSV of the history list (one row per request)."""
    import csv as _csv
    import io
    buf = io.StringIO()
    w = _csv.writer(buf)
    w.writerow(["id", "time", "method", "scheme", "host", "port", "path",
                "status", "mime", "length", "duration_ms", "error", "url"])
    for r in rows:
        w.writerow([r["id"],
                    time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["ts"] or 0)),
                    csv_safe(r["method"]), r["scheme"], csv_safe(r["host"]),
                    r["port"], csv_safe(r["path"]),
                    r["status"], csv_safe(r["mime"]), r["length"],
                    r["duration_ms"],
                    csv_safe(r["error"] or ""), csv_safe(r["url"])])
    return buf.getvalue()
