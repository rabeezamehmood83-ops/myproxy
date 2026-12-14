# Drop-in ACTIVE probe — sends its own requests during scans.
#
# Example: a simple .env / .git exposure probe that works for ANY scanned
# request's host. The scanner calls probe(raw, scheme, send) once per
# request you scan; `send` is an async httpx wrapper (returns .status_code,
# .headers, .text). Return one finding dict, a list of them, or None.
#
# Keep probes NON-DESTRUCTIVE: read-only GETs, safe markers, no writes.

TITLE = "Common sensitive file exposure"

PATHS = (
    "/.env", "/.git/config", "/.env.local", "/config.php.bak",
    "/server-status", "/.DS_Store",
)


def _verdict(path: str, status: int, text: str) -> dict | None:
    text = text[:4000]
    if status == 200 and len(text) > 0 and "<html" not in text.lower():
        if path == "/.env" and "=" in text and any(
                k in text for k in ("KEY", "SECRET", "PASSWORD", "TOKEN")):
            return {"severity": "High", "title": ".env file exposed",
                    "detail": f"GET {path} returned key=value content — "
                              "application secrets are public."}
        if path == "/.git/config" and "[core]" in text:
            return {"severity": "High", "title": ".git/config exposed",
                    "detail": "GET /.git/config returned a git config — the "
                              "whole repository may be downloadable."}
        if path == "/server-status" and ("Apache Status" in text
                                         or "Server uptime" in text):
            return {"severity": "Medium", "title": "server-status exposed",
                    "detail": "mod_status page is public: live requests, "
                              "IPs and vhosts are readable."}
        if path == "/.DS_Store" and text[:4] == b"\x00\x00" * 2:
            return {"severity": "Low", "title": ".DS_Store exposed",
                    "detail": "macOS directory listing leak — may reveal "
                              "filenames."}
    return None


async def probe(raw, scheme, send):
    findings = []
    first_line = raw.splitlines()[0] if raw else "GET / HTTP/1.1"
    path = first_line.split(" ")[1] if " " in first_line else "/"
    host_line = next((l for l in raw.splitlines()
                      if l.lower().startswith("host:")), "Host: localhost")
    host = host_line.split(":", 1)[1].strip()
    import re as _re
    m = _re.match(r"^(https?)://", host)   # tolerate full origins pasted as Host
    if m:
        scheme = m.group(1)
        host = host.split("://", 1)[1]
    for p in PATHS:
        r = await send("GET", f"{scheme}://{host}{p}", {}, "")
        text = r.text if hasattr(r, "text") else ""
        f = _verdict(p, r.status_code, text)
        if f:
            findings.append(f)
        if p == "/.DS_Store" and getattr(r, "status_code", 0) == 200 and\
                "Bud1" in (getattr(r, "content", b"") or b"")[:100].decode(
                    "latin-1", "replace"):
            findings.append({"severity": "Low", "title": ".DS_Store exposed",
                             "detail": "macOS directory metadata leak — "
                                       "may reveal filenames."})
    return findings
