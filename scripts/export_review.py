"""Export a REDACTED review bundle of a running myproxy session.

Run it from the myproxy folder while myproxy is running:

    Windows:      .venv\\Scripts\\python scripts\\export_review.py
    Linux/macOS:  .venv/bin/python scripts/export_review.py

Options:
    --port 8008            console/API port (default: MYPROXY_API_PORT or 8008)
    --skip-host claude.ai  leave a host (and its subdomains) out entirely; repeatable
    --bodies               include the first 400 characters of text bodies
                           (redacted). Off by default.

Writes myproxy-review-<date>.zip next to this folder's parent (the myproxy
folder). Nothing is uploaded anywhere: you decide whether to share the file.

What is redacted before anything is written to disk:
  * header VALUES for Cookie, Set-Cookie, Authorization, Proxy-Authorization
    and any header whose name contains token/auth/key/secret/session/csrf/
    signature/password
  * query-string and form/JSON values whose NAME looks sensitive
    (token, key, code, session, sig, password, auth, secret, state, ...)
  * long opaque values anywhere in URLs/bodies (JWTs, 32+ char hex/base64)
  * cookie VALUES in the Cookies view (names are kept)
Kept: methods, hosts, paths, status codes, sizes, timings, MIME types,
header NAMES, JA4 fingerprints, issues, endpoints, scope/rules, log lines.

Standard library only.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                      # the myproxy folder

R = "‹redacted›"
SENSITIVE_NAME = re.compile(
    r"(cookie|token|auth|key|secret|session|sess|sid|csrf|xsrf|signature|"
    r"\bsig\b|passw|pwd|pass\b|otp|code|state|nonce|ticket|credential|"
    r"bearer|jwt|apikey|api_key|access|refresh|private|email|phone)", re.I)
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")
OPAQUE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9+/_-]{40,}={0,2})(?![A-Za-z0-9])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def scrub_text(s: str) -> str:
    if not s:
        return s
    s = JWT.sub(R, s)
    s = EMAIL.sub(R, s)
    return OPAQUE.sub(R, s)


def scrub_url(url: str) -> str:
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return scrub_text(url)
    q = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    q2 = [(k, R if (SENSITIVE_NAME.search(k) and v) else scrub_text(v)) for k, v in q]
    netloc = p.hostname or ""
    if p.port:
        netloc += f":{p.port}"
    path = scrub_text(p.path)
    return urllib.parse.urlunsplit((p.scheme, netloc, path,
                                    urllib.parse.urlencode(q2, safe=":/,‹›"), ""))


def scrub_headers(raw: str) -> list[list[str]]:
    """Raw header block (first line may be the request line) → [[name, value]]."""
    out = []
    for i, line in enumerate((raw or "").splitlines()):
        if i == 0 and ":" not in line.split(" ")[0] and " " in line:
            parts = line.split(" ")
            if len(parts) >= 2:
                parts[1] = scrub_url("http://x" + parts[1])[len("http://x"):]\
                    if parts[1].startswith("/") else scrub_url(parts[1])
            out.append(["_line", " ".join(parts)])
            continue
        if ":" not in line:
            continue
        name, _, val = line.partition(":")
        name, val = name.strip(), val.strip()
        if SENSITIVE_NAME.search(name):
            val = R if val else ""
        else:
            val = scrub_text(val)
        out.append([name, val])
    return out


def scrub_body(body: str, limit: int) -> str:
    body = (body or "")[: limit * 4]
    try:                                            # JSON: redact by key name
        obj = json.loads(body)

        def walk(o):
            if isinstance(o, dict):
                return {k: (R if SENSITIVE_NAME.search(str(k)) else walk(v))
                        for k, v in o.items()}
            if isinstance(o, list):
                return [walk(x) for x in o]
            return scrub_text(o) if isinstance(o, str) else o
        body = json.dumps(walk(obj), ensure_ascii=False)
    except (ValueError, TypeError):
        if "=" in body and "&" in body and "\n" not in body[:200]:   # form
            pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
            body = "&".join(f"{k}={R if SENSITIVE_NAME.search(k) else scrub_text(v)}"
                            for k, v in pairs)
        else:
            body = scrub_text(body)
    return body[:limit]


URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>]+")


def deep_scrub(o, key: str = ""):
    """Any JSON-ish structure: URLs anywhere are scrubbed, values under a
    sensitive-looking key are blanked, everything else gets scrub_text."""
    if isinstance(o, dict):
        return {k: deep_scrub(v, str(k)) for k, v in o.items()}
    if isinstance(o, list):
        return [deep_scrub(x, key) for x in o]
    if isinstance(o, str):
        if key and SENSITIVE_NAME.search(key) and o:
            return R
        return scrub_text(URL_IN_TEXT.sub(lambda m: scrub_url(m.group(0)), o))
    return o


class Api:
    def __init__(self, port: int, token: str):
        self.base = f"http://127.0.0.1:{port}"
        self.token = token
        self.calls = 0

    def get(self, path: str, raw: bool = False):
        for attempt in range(8):
            self.calls += 1
            if self.calls % 15 == 0:
                time.sleep(1.0)                    # stay under 600 req / 30 s
            req = urllib.request.Request(self.base + path,
                                         headers={"x-myproxy-token": self.token})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    data = r.read()
                    return data if raw else json.loads(data or b"null")
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    time.sleep(3 + attempt * 2)
                    continue
                if e.code in (404, 400):
                    return None
                raise
        raise RuntimeError(f"gave up on {path} (rate limited)")


def host_skipped(host: str, skips: list[str]) -> bool:
    h = (host or "").lower()
    return any(h == s or h.endswith("." + s) for s in skips)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("MYPROXY_API_PORT", "8008")))
    ap.add_argument("--skip-host", action="append", default=[])
    ap.add_argument("--bodies", action="store_true")
    a = ap.parse_args()
    skips = [s.lower().lstrip(".") for s in a.skip_host]

    tok_path = os.path.join(ROOT, ".token")
    try:
        token = open(tok_path, encoding="utf-8").read().strip()
    except OSError:
        print(f"ERROR: {tok_path} not found - run this from the myproxy folder "
              "while myproxy is running.")
        return 1
    api = Api(a.port, token)
    try:
        api.get("/api/settings")
    except (urllib.error.URLError, ConnectionError) as e:
        print(f"ERROR: cannot reach myproxy on port {a.port} ({e}). "
              f"Is it running? Try --port.")
        return 1

    print("Reading history list ...")
    rows, offset = [], 0
    while True:
        page = api.get(f"/api/history?limit=1000&offset={offset}&sort=id&direction=asc")
        batch = (page or {}).get("rows") or []
        rows += batch
        total = (page or {}).get("total", 0)
        offset += len(batch)
        if not batch or offset >= total:
            break
    kept = [r for r in rows if not host_skipped(r.get("host"), skips)]
    print(f"  {len(rows)} rows, {len(rows) - len(kept)} skipped by --skip-host")

    print(f"Reading {len(kept)} request details (redacting as it goes) ...")
    out_rows = []
    for n, r in enumerate(kept, 1):
        d = api.get(f"/api/history/{r['id']}") or {}
        item = {
            "id": r.get("id"), "ts": r.get("ts"), "method": r.get("method"),
            "host": r.get("host"), "url": scrub_url(r.get("url") or ""),
            "status": r.get("status"), "mime": r.get("mime"),
            "length": r.get("length"), "duration_ms": r.get("duration_ms"),
            "error": scrub_text(r.get("error") or ""),
            "highlight": r.get("highlight"),
            "ja4": (d.get("tags") or {}).get("ja4"),
            "req_headers": scrub_headers(d.get("req_headers")),
            "resp_headers": scrub_headers(d.get("resp_headers")),
            "req_body_len": len(d.get("req_body") or ""),
            "resp_body_len": len(d.get("resp_body") or ""),
        }
        if a.bodies:
            item["req_body"] = scrub_body(d.get("req_body"), 400)
            if re.search(r"text|json|xml|javascript|html", r.get("mime") or "", re.I):
                item["resp_body"] = scrub_body(d.get("resp_body"), 400)
        out_rows.append(item)
        if n % 100 == 0 or n == len(kept):
            print(f"  {n}/{len(kept)}")

    print("Reading issues, endpoints, sitemap, fingerprints, stats, rules ...")
    issues = [dict(i, url=scrub_url(i.get("url") or ""),
                   evidence=scrub_text(str(i.get("evidence") or ""))[:300])
              for i in (api.get("/api/issues") or [])
              if not host_skipped(i.get("host"), skips)]
    endpoints = api.get("/api/endpoints") or []
    if isinstance(endpoints, list):
        endpoints = [e for e in endpoints if not host_skipped(e.get("host"), skips)]
    cookies = api.get("/api/cookies") or []
    if isinstance(cookies, list):
        cookies = [{k: (R if k in ("value", "raw", "set_cookie") else v)
                    for k, v in c.items()} for c in cookies
                   if not host_skipped(c.get("host") or c.get("domain"), skips)]
    extra = {}
    for name, path in (("sitemap", "/api/sitemap"), ("tlsfp", "/api/tlsfp"),
                       ("stats", "/api/stats"), ("settings", "/api/settings"),
                       ("docket", "/api/docket"), ("scoreboard", "/api/scoreboard")):
        try:
            extra[name] = api.get(path)
        except Exception as e:                      # one view must not sink the export
            extra[name] = {"error": str(e)}
    extra_s = json.dumps(deep_scrub(extra), ensure_ascii=False, default=str)

    log_tail = ""
    lp = os.path.join(ROOT, "logs", "myproxy.log")
    if os.path.exists(lp):
        with open(lp, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-1500:]
        log_tail = scrub_text("".join(lines))
        for s in skips:
            log_tail = "\n".join(l for l in log_tail.splitlines() if s not in l.lower())

    meta = {"exported": _dt.datetime.now().isoformat(timespec="seconds"),
            "rows_total": len(rows), "rows_exported": len(out_rows),
            "skipped_hosts": skips, "bodies": a.bodies,
            "python": sys.version.split()[0], "platform": sys.platform}
    try:
        sys.path.insert(0, ROOT)
        from backend import __version__ as v
        meta["myproxy_version"] = v
    except Exception:
        pass

    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M")
    out = os.path.join(ROOT, f"myproxy-review-{stamp}.zip")
    issues, endpoints, cookies = deep_scrub(issues), deep_scrub(endpoints), deep_scrub(cookies)
    log_tail = URL_IN_TEXT.sub(lambda m: scrub_url(m.group(0)), log_tail)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("meta.json", json.dumps(meta, indent=2))
        z.writestr("history.json", json.dumps(out_rows, ensure_ascii=False))
        z.writestr("issues.json", json.dumps(issues, ensure_ascii=False, indent=1))
        z.writestr("endpoints.json", json.dumps(endpoints, ensure_ascii=False))
        z.writestr("cookies.json", json.dumps(cookies, ensure_ascii=False))
        z.writestr("views.json", extra_s)
        z.writestr("myproxy.log", log_tail)
    print(f"\nDone: {out}")
    print(f"  {len(out_rows)} requests, {len(issues)} issues, {api.calls} API calls")
    print("  Secrets were redacted. Open the zip and look before sharing it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
