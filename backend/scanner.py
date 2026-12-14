"""
Passive scanner  —  checks plus modern security headers and a
secret/PII detector.

Everything here only *inspects* captured traffic; it never sends anything.
The secrets module finds what normally requires third-party Burp extensions
(Trufflehog-style key detection, Luhn-validated card numbers, stack traces,
SQL errors, internal IP disclosure).

: drop-in checks from the checks/ folder (see backend/checks.py) run after
the built-in rules, so custom findings land in the same Issues table.
"""
import re

from . import checks, db

SECRET_PATTERNS = [
    ("High", "AWS access key in response",
     re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    #  field review: Google *browser* keys (Maps, Firebase, YouTube embed)
    # are public by design and appear on most real sites — 8 "High" findings
    # in one session, none actionable. Low: worth checking the key's API and
    # referrer restrictions, not a leaked secret by itself.
    ("Low", "Google API key in response",
     re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("High", "Private key block in response",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----")),
    ("High", "Slack token in response",
     re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Medium", "JWT in response",
     re.compile(r"\beyJ[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_.+/=-]{4,}\b")),
    ("Medium", "Possible credential in response",
     re.compile(r"(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|password)"
                r"['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-./+=]{12,}['\"]", re.I)),
    ("Medium", "Stack trace disclosed",
     re.compile(r"(Traceback \(most recent call last\)|"
                r"Exception in thread|at (?:org|com|sun)\.[a-z]+\.)")),
    ("Medium", "SQL error disclosed",
     re.compile(r"(SQL syntax.*?MySQL|ORA-\d{5}|SQLite3?::|unterminated quoted string|"
                r"pg_query\(\)|PSQLException)")),
    ("Info", "Internal IP disclosed",
     re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")),
    ("Info", "Email address disclosed",
     re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

_CARD = re.compile(r"\b(\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,4})\b")


def _card_brand(d: str) -> str | None:
    """Issuer for a digit string by IIN prefix AND length, else None.
     field review: Luhn alone flagged 31 "cards" on real shopping
    sites — all-zero placeholders (0000-000000000000 passes Luhn), 13-digit
    product / blog IDs. A real PAN has a real issuer prefix and length."""
    n = len(d)
    if n < 13 or len(set(d)) == 1:
        return None
    p2, p3, p4, p6 = int(d[:2]), int(d[:3]), int(d[:4]), int(d[:6])
    if d[0] == "4" and n in (13, 16, 19):
        return "Visa"
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and n == 16:
        return "Mastercard"
    if p2 in (34, 37) and n == 15:
        return "Amex"
    if (p4 == 6011 or p2 == 65 or 644 <= p3 <= 649
            or 622126 <= p6 <= 622925) and 16 <= n <= 19:
        return "Discover"
    if 3528 <= p4 <= 3589 and 16 <= n <= 19:
        return "JCB"
    if (300 <= p3 <= 305 or p2 in (36, 38, 39)) and 14 <= n <= 19:
        return "Diners"
    if p2 == 62 and 16 <= n <= 19:
        return "UnionPay"
    return None


def _luhn(num: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", num)]
    if not 12 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def passive_scan(flow) -> list:
    """Inspect one flow and return a list of issue dicts."""
    issues: list = []
    rq, rs = flow.request, flow.response
    h = {k.lower(): v for k, v in rs.headers.items()}
    url = rq.pretty_url

    def add(sev, title, detail):
        issues.append({"severity": sev, "title": title, "detail": detail})

    # --- Transport security -------------------------------------------
    if rq.scheme == "https" and "strict-transport-security" not in h:
        add("Low", "Missing HSTS header", url)

    ctype = h.get("content-type", "")
    if "text/html" in ctype:
        csp = h.get("content-security-policy", "")
        if not csp:
            add("Info", "No Content-Security-Policy", url)
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            add("Low", "Clickjacking protection missing", url)
        if "x-content-type-options" not in h:
            add("Info", "Missing X-Content-Type-Options", url)
        if "referrer-policy" not in h:
            add("Info", "Missing Referrer-Policy", url)
        if "permissions-policy" not in h:
            add("Info", "Missing Permissions-Policy", url)

    # --- Cookie flags --------------------------------------------------
    for cookie in rs.headers.get_all("set-cookie"):
        low = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        if "secure" not in low and rq.scheme == "https":
            add("Low", f"Cookie '{name}' without Secure flag", cookie)
        if "httponly" not in low:
            add("Low", f"Cookie '{name}' without HttpOnly flag", cookie)
        if "samesite" not in low:
            add("Info", f"Cookie '{name}' without SameSite", cookie)

    # --- CORS ----------------------------------------------------------
    #  field review: "* + credentials" was Medium, but browsers refuse
    # credentialed reads for a wildcard origin, so it is not exploitable on
    # its own (27 findings on ad/analytics hosts in one session). Passive
    # traffic cannot show whether a server would echo ANY origin — that is
    # the active Scanner's "cors" probe. Only `null` is risky by itself:
    # sandboxed iframes and file:// pages send Origin: null.
    acao = (h.get("access-control-allow-origin") or "").strip()
    acac = h.get("access-control-allow-credentials", "").strip().lower() == "true"
    if acac and acao == "null":
        add("Medium", "CORS allows the 'null' origin with credentials", url)
    elif acac and acao == "*":
        add("Info", "CORS wildcard with credentials (browsers ignore it)",
            url + " — not exploitable alone; run the active Scanner 'cors' "
                  "probe to test whether arbitrary origins are reflected")

    # --- Information disclosure ---------------------------------------
    server = h.get("server", "")
    if any(ch.isdigit() for ch in server):
        add("Info", "Server version disclosed", server)
    if "x-powered-by" in h:
        add("Info", "X-Powered-By header present", h["x-powered-by"])

    # --- Secrets / PII in the body -------------------------------------
    try:
        body = rs.get_text(strict=False) or ""
    except ValueError:
        body = ""
    if body:
        for sev, title, rx in SECRET_PATTERNS:
            m = rx.search(body)
            if m:
                snippet = m.group(0)
                if len(snippet) > 120:
                    snippet = snippet[:117] + "..."
                add(sev, title, snippet)
        for m in _CARD.finditer(body):
            digits = re.sub(r"\D", "", m.group(1))
            brand = _card_brand(digits)
            if brand and _luhn(digits):
                # masked like a receipt: the finding must not become a
                # second copy of the card number in the evidence store
                add("High", "Credit card number in response",
                    f"{brand} {digits[:6]}…{digits[-4:]} ({len(digits)} digits)")
                break

    # --- Drop-in checks: user files from checks/ run last, and any
    # exception inside them is contained by checks.run_passive itself.
    try:
        req_body = rq.get_text(strict=False) if rq.content else ""
        issues += checks.run_passive(
            url, rs.status_code, db.headers_text(rq.headers), req_body,
            dict(rs.headers), body)
    except Exception:                      # checks must never break storage
        pass

    return _dedupe(issues)


def _dedupe(issues: list) -> list:
    """Drop duplicate (title) findings within a single flow."""
    seen, out = set(), []
    for i in issues:
        if i["title"] not in seen:
            seen.add(i["title"])
            out.append(i)
    return out
