"""
Session grants + the Agent Firewall — "borrow without holding".

The structural gap this closes: the moment you share a session with a script,
an agent or a teammate, the FULL session walks out the door — every cookie,
no scope, no budget, no audit trail, revocation impossible.

A grant is the opposite shape:
  * the session's cookies are ENCRYPTED AT REST and never shown again, not
    even to the borrower — the agent sends `MPX-Grant: <token>` and myproxy
    injects the cookies itself at proxy time;
  * the grant is locked to ONE host, ONE path prefix, ONE method set;
  * it burns out on three fuses: time-to-live, request rate, total response
    bytes (the exfil budget) and max uses;
  * every decision — allow AND deny, with the reason — is appended to the
    Evidence Vault;
  * revoke kills it instantly, mid-flight.

Crypto (stdlib-only, so the tool never grows a hard dependency for this):
  * key = 32 random bytes in `<db dir>/.grantkey`, mode 0600 — separate file
    from the DB for the same reason as the vault key;
  * encrypt-then-MAC with an HMAC-SHA256 keystream in CTR mode:
    nonce(16B) || ciphertext || HMAC(key, nonce||ct). Nonces come from
    `secrets` (never reused). Nothing is rolled by hand that the platform
    provides: hashing, MAC and randomness are stdlib primitives; only the
    CTR composition is ours, and it is decrypt-or-fail (bad MAC → no
    plaintext is ever released).
"""
import base64
import hashlib
import hmac
import json
import os
import posixpath
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit, unquote

from . import db

GRANT_HEADER = "MPX-Grant"
KEY_PATH = None                     # resolved lazily against db.DB_PATH
_RATE: dict[str, deque] = {}        # token_hash -> timestamps (sliding window)

MAX_NAME = 80
MAX_PREFIX = 300
ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


class GrantError(ValueError):
    """User-facing grant creation failure (HTTP 400)."""


# ------------------------------------------------------------------ crypto
def _key() -> bytes:
    global KEY_PATH
    path = KEY_PATH or os.path.join(
        os.path.dirname(os.path.abspath(db.DB_PATH)), ".grantkey")
    KEY_PATH = path
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            with open(path, "rb") as f:
                raw = f.read()
            if len(raw) == 32:
                return raw
        raw = secrets.token_bytes(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return raw
    except OSError as e:
        raise GrantError(f"grant key storage unavailable: {e}") from e


def reset_grant_key_cache():
    global KEY_PATH
    KEY_PATH = None
    _RATE.clear()


def _keystream(key: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        out.extend(hmac.new(key, nonce + counter.to_bytes(8, "big"),
                            hashlib.sha256).digest())
        counter += 1
    return bytes(out[:n])


def encrypt_secret(plaintext: str, key: bytes | None = None) -> str:
    key = key or _key()
    nonce = secrets.token_bytes(16)
    pt = plaintext.encode("utf-8")
    ks = _keystream(key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    mac = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return "v1." + base64.b64encode(nonce + ct + mac).decode()


def decrypt_secret(blob: str, key: bytes | None = None) -> str:
    """Decrypt-or-fail: any tampering raises ValueError before a byte of
    plaintext exists."""
    key = key or _key()
    try:
        kind, _, payload = blob.partition(".")
        if kind != "v1":
            raise ValueError("bad blob version")
        raw = base64.b64decode(payload, validate=True)
        nonce, ct, mac = raw[:16], raw[16:-32], raw[-32:]
        want = hmac.new(key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(want, mac):
            raise ValueError("MAC mismatch — evidence of tampering")
        ks = _keystream(key, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks)).decode("utf-8")
    except (ValueError, IndexError) as e:
        if "MAC mismatch" in str(e) or "bad blob" in str(e):
            raise
        raise ValueError("corrupt grant blob") from e


# ------------------------------------------------------- cookie harvesting
def _cookie_safe(pair: str) -> bool:
    """a cookie pair is INJECTED verbatim as a header value at
    proxy time — refuse any pair carrying CR/LF/control bytes, whatever its
    source (pasted session OR harvested Set-Cookie)."""
    return all((c == "\t") or (0x20 <= ord(c) <= 0x7e) or ord(c) > 0x7f
               for c in pair)


def _hex_or(c: str) -> str:
    """Stable display form for the control char named in a GrantError."""
    return f"U+{ord(c):04X}" if (ord(c) < 0x20 or ord(c) == 0x7f) else c


def _jar_for_host(host: str) -> str | None:
    """Merged Cookie header for `host` from FULL-VALUE observed Set-Cookies.

    db.cookies() truncates values to 120 chars for display — grants need the
    real thing, so this re-parses the stored response headers directly.
    Merge rule matches db.cookie_header_for: freshest observed value wins.
    pairs with control characters are never harvested.
    """
    host = (host or "").lower()
    if not host:
        return None
    d = db.connect()
    with db._LOCK:
        rows = d.execute(
            # resp_headers is SEALED at rest — a SQL LIKE cannot
            # match ciphertext. Pull recent rows and filter after the row
            # factory unseals them.
            "SELECT host, ts, resp_headers FROM history "
            "WHERE status > 0 ORDER BY ts DESC LIMIT 500").fetchall()
    matches: dict[str, str] = {}
    for r in reversed(rows):          # oldest first: freshest overwrites
        chost = (r["host"] or "").lower().lstrip(".")
        if chost != host and not chost.endswith("." + host)\
                and not host.endswith("." + chost):
            continue
        for line in (r["resp_headers"] or "").split("\n"):
            if not line.lower().startswith("set-cookie:"):
                continue
            cookie = line.split(":", 1)[1].strip()
            name, _, value = cookie.partition("=")
            name = name.strip()
            if name:
                val = value.split(";", 1)[0].strip()
                if not _cookie_safe(f"{name}={val}"):
                    continue            # never harvest an injectable pair
                matches[name] = val
    if not matches:
        return None
    return "; ".join(f"{n}={v}" for n, v in matches.items())


def _cookie_names(cookie: str) -> list[str]:
    """Names only, never values — safe for listings and audit records."""
    return sorted({n.strip() for n, _ in
                   (p.split("=", 1) for p in (cookie or "").split(";"))
                   if n.strip()})


# ------------------------------------------------------------------ grants
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_grant(name: str, host: str, path_prefix: str = "/",
                 methods: list[str] | None = None,
                 ttl_min: int = 60, rate_min: int = 60,
                 budget_kb: int = 2048, max_uses: int = 200,
                 session: str | None = None,
                 port: int | None = None,
                 harm_budget: int = 0) -> dict:
    """Issue a grant. Returns the FULL token exactly once — it is never
    stored in plaintext (sha256 at rest) and never shown again.

    grants were port-blind — a grant for a
    bare hostname authorized EVERY port of that host, so a borrowed session
    could be aimed at other services on the same machine (admin panels, the
    OOB listener, anything). `port` pins the grant to one port; None keeps
    the historical any-port behavior for old grants.

     (harm metering): `harm_budget` gives the grant a SECOND, orthogonal
    fuse measured in harm units (weighted content classes + size), not
    bytes — a 2 KB body carrying an AWS key costs 60+, a 2 MB cat page
    costs ~128. 0 disables metering for the grant (legacy behavior)."""
    name = (name or "").strip()[:MAX_NAME]
    if not name:
        raise GrantError("name the grant")
    host = (host or "").strip().lower().rstrip(".")
    if not host or "/" in host or " " in host or ":" in host:
        raise GrantError(f"grant host must be a bare hostname, got {host!r}")
    # glibc getaddrinfo parses a bare integer as a
    # decimal IPv4 address — "2130706433" IS 127.0.0.1. A grant created for
    # an alias host authorizes a canonical host the operator never named
    # (measured live: the proxy dialed 127.0.0.1 through a '2130706433'
    # grant). Refuse integer/hex IP aliases at creation; fail-closed.
    if host.isdigit() or (host.startswith("0x") and len(host) > 2 and
                          all(c in "0123456789abcdef" for c in host[2:])):
        raise GrantError("host must be a DNS name or canonical dotted-quad "
                         "IP — integer/hex IP aliases are refused (scope "
                         "confusion: 2130706433 is 127.0.0.1)")
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise GrantError("port must be an integer 1-65535")
        if not (1 <= port <= 65535):
            raise GrantError("port must be an integer 1-65535")
    prefix = (path_prefix or "/").strip()
    if not prefix.startswith("/") or len(prefix) > MAX_PREFIX:
        raise GrantError("path_prefix must start with / (max 300 chars)")
    methods = [m.upper() for m in (methods or ["GET"])]
    if not methods or any(m not in ALLOWED_METHODS for m in methods):
        raise GrantError(
            f"methods must be from {sorted(ALLOWED_METHODS)}")

    def _int_field(value, fname, lo, hi):
        # Python's json parser accepts the
        # NaN literal and pydantic let a float nan reach this function —
        # int(nan) then died as an UNHANDLED ValueError (500 on hostile
        # input; fail-closed but blind). Coerce defensively: every numeric
        # grant field refuses non-finite/non-numeric values with a 400.
        try:
            iv = int(value)
        except (TypeError, ValueError, OverflowError):
            raise GrantError(f"{fname} must be a finite integer")
        if iv != iv:                       # NaN survives int() as an error,
            raise GrantError(f"{fname} must be a finite integer")  # belt+braces
        return max(lo, min(iv, hi))

    ttl_min = _int_field(ttl_min, "ttl_min", 1, 60 * 24 * 30)  # ≤ 30 days
    rate_min = _int_field(rate_min, "rate_min", 1, 10000)
    budget_kb = _int_field(budget_kb, "budget_kb", 1, 10 * 1024 * 1024)
    max_uses = _int_field(max_uses, "max_uses", 1, 100000)
    harm_budget = _int_field(harm_budget, "harm_budget", 0, 100000000)

    cookie = (session or "").strip() or _jar_for_host(host)
    if not cookie:
        raise GrantError(
            f"no observed session for {host} — capture a logged-in request "
            f"first, or paste a Cookie header")
    # a cookie value is injected verbatim as
    # the request's Cookie HEADER at proxy time — any CR/LF inside the
    # session string smuggles extra headers onto the wire ( shipped
    # `sid=DEV\r\nX-MyProxy-Pwn: …` through a 200-created grant and the raw
    # target captured TWO headers). Cookie headers may only carry printable
    # ASCII; refuse everything else BEFORE a token is minted.
    _bad = [c for c in cookie if (ord(c) < 0x20 and c != "\t") or ord(c) == 0x7f]
    if _bad:
        raise GrantError(
            "session cookie contains control characters "
            f"({[_hex_or(c) for c in _bad[:4]]}) — header injection is not "
            "allowed; paste a clean Cookie header")

    token = "mpxg_" + secrets.token_urlsafe(24)
    now = time.time()
    d = db.connect()
    with db._LOCK:
        cur = d.execute(
            """INSERT INTO grants (name, host, port, path_prefix, methods,
                   token_hash, cookie_enc, rate_min, budget_kb, max_uses,
                   created, expires, harm_budget)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (name, host, port, prefix, json.dumps(methods), _token_hash(token),
             encrypt_secret(cookie), rate_min, budget_kb, max_uses,
             now, now + ttl_min * 60, harm_budget))
        d.commit()
        gid = cur.lastrowid
    from . import vault
    vault.record("grant_created", {
        "grant_id": gid, "name": name, "host": host, "port": port,
        "path_prefix": prefix,
        "methods": methods, "ttl_min": ttl_min, "rate_min": rate_min,
        "budget_kb": budget_kb, "max_uses": max_uses,
        "harm_budget": harm_budget,
        "cookie_names": _cookie_names(cookie),
    })
    return {"id": gid, "token": token, "name": name, "host": host,
            "port": port, "path_prefix": prefix, "methods": methods,
            "ttl_min": ttl_min,
            "rate_min": rate_min, "budget_kb": budget_kb,
            "max_uses": max_uses, "harm_budget": harm_budget}


def get_grant_by_token_hash(th: str) -> dict | None:
    row = db.connect().execute(
        "SELECT * FROM grants WHERE token_hash = ?", (th,)).fetchone()
    return dict(row) if row else None


# the exfil fuse was check-then-act across
# awaits. `evaluate()` runs at REQUEST time and `spend()` at RESPONSE time —
# between them the event loop serves other requests, and every one of those
# still saw bytes_out == 0.  pulled 300,000 bytes through a 2,048-
# byte budget with 10 concurrent requests (2× 200s, live-proven). Correction: every
# ALLOWED request RESERVES a conservative estimate before the response is
# known; the budget check counts reserved bytes; spend() settles the actual
# number. With one event loop and no await inside evaluate/spend, the
# reserve+settle pair is atomic.
_INFLIGHT: dict[str, int] = defaultdict(int)
_RESERVE_BYTES = int(os.environ.get("MYPROXY_GRANT_RESERVE_KB", "64")) * 1024


def inflight_bytes(th: str) -> int:
    return _INFLIGHT.get(th, 0)


def release_reserve(token: str):
    """Settle the reservation for a request that died before a response
    existed (connection error hook) — the estimate must not leak forever."""
    th = _token_hash((token or "").strip())
    _INFLIGHT[th] = max(0, _INFLIGHT[th] - _RESERVE_BYTES)


def evaluate(token: str, method: str, url: str,
             now: float | None = None) -> dict:
    """The firewall decision for one request. Pure function of
    (token, method, url, now) + persisted counters — trivially testable."""
    now = now if now is not None else time.time()
    th = _token_hash((token or "").strip())
    g = get_grant_by_token_hash(th)
    if not g:
        return {"allowed": False, "reason": "unknown grant token", "grant": None}
    if g["revoked"]:
        return {"allowed": False, "reason": "grant revoked", "grant": g}
    if g["expires"] and now > g["expires"]:
        return {"allowed": False, "reason": "grant expired", "grant": g}
    if g["max_uses"] and g["uses"] >= g["max_uses"]:
        return {"allowed": False, "reason": "use budget exhausted", "grant": g}
    if (g["budget_kb"] or 0) and\
            g["bytes_out"] + _INFLIGHT.get(th, 0) >= g["budget_kb"] * 1024:
        return {"allowed": False, "reason": "byte budget exhausted "
                "(exfil cap)", "grant": g}
    try:
        methods = json.loads(g["methods"] or "[]")
    except (ValueError, TypeError):
        methods = []
    if (method or "GET").upper() not in methods:
        return {"allowed": False, "reason": f"method {method} not granted",
                "grant": g}
    sp = urlsplit(url or "")
    rhost = (sp.hostname or "").lower()
    if rhost != (g["host"] or "").lower():
        return {"allowed": False, "reason": f"host {rhost} outside grant "
                f"scope ({g['host']})", "grant": g}
    # PORT lock — same host, different port is a different
    # service. Grants created without a port (legacy) stay any-port.
    if g["port"]:
        try:
            rport = sp.port
        except ValueError:
            rport = None
        if rport is None:
            rport = {"http": 80, "https": 443}.get(sp.scheme)
        if rport != g["port"]:
            return {"allowed": False, "reason": f"port {rport} outside grant "
                    f"scope (:{g['port']})", "grant": g}
    prefix = g["path_prefix"] or "/"
    # BOUNDARY match. The old startswith(prefix) let a
    # grant scoped to /api authorize /api-EVIL and /apix.
    path = sp.path or "/"
    # the boundary check was LEXICAL ONLY —
    # dot-segments and percent-escapes normalize OUTSIDE the prefix on any
    # conforming upstream (RFC 3986 §5.2.4 remove_dot_segments; nginx,
    # express, django all normalize before routing). Measured live: a grant
    # scoped to /api authorized /api/../admin and /api/%2e%2e/admin and the
    # normalizing upstream served the /admin zone. The decision now runs on
    # BOTH the raw and the RFC-normalized, percent-decoded path — and any
    # surviving dot-segment is refused outright (fail-closed).
    norm = posixpath.normpath(unquote(path))

    def _inside(p: str) -> bool:
        if prefix == "/":
            return True
        if prefix.endswith("/"):
            return p.startswith(prefix)
        return p == prefix or p.startswith(prefix + "/")

    if not _inside(path) or not _inside(norm) or ".." in norm.split("/"):
        return {"allowed": False,
                "reason": f"path outside prefix {prefix} "
                          "(dot-segment/escape traversal refused)",
                "grant": g}
    # rate: sliding window per grant
    win = _RATE.setdefault(th, deque())
    while win and win[0] < now - 60:
        win.popleft()
    if len(win) >= (g["rate_min"] or 60):
        return {"allowed": False, "reason": "rate limit exceeded", "grant": g}
    if len(win) >= 10000:                        # bounded memory per grant
        win.clear()
    win.append(now)
    try:
        cookie = decrypt_secret(g["cookie_enc"] or "")
    except ValueError as e:
        return {"allowed": False, "reason": f"session blob unusable: {e}",
                "grant": g}
    # the  gate ran at CREATION only.
    #  tampered the row's cookie_enc directly (the legacy-row /
    # DB-tamper path) and evaluate() injected the CRLF cookie with no
    # re-validation — the firewall served it (200; the wire stayed clean
    # only because mitmproxy's serializer swallowed it, and 's
    # live b_phase run PROVED the same injection path can land). The gate
    # now re-runs HERE, at proxy time, on the decrypted value — fail-closed
    # whatever the source of the row.
    if not _cookie_safe(cookie):
        _bad = [c for c in cookie
                if (ord(c) < 0x20 and c != "\t") or ord(c) == 0x7f]
        return {"allowed": False,
                "reason": "session cookie carries control characters "
                          f"({[_hex_or(c) for c in _bad[:4]]}) — refused "
                          "at proxy time (header injection)",
                "grant": g}
    # reserve a conservative byte estimate for this in-flight
    # request BEFORE it leaves the proxy — concurrent requests all see the
    # reservation, so the fuse holds under concurrency ('s 300 KB
    # through a 2 KB budget). spend() settles the actual size later.
    if g["budget_kb"]:
        _INFLIGHT[th] += _RESERVE_BYTES
    return {"allowed": True, "reason": "ok", "grant": g, "cookie": cookie}


def note_use(token: str, allowed: bool, url: str, resp_bytes: int = 0):
    """Persist counters + audit AFTER the decision. Denials burn no byte
    budget but do burn the audit trail (in the vault, forever)."""
    th = _token_hash((token or "").strip())
    d = db.connect()
    with db._LOCK:
        if allowed:
            d.execute("UPDATE grants SET uses = uses + 1, allowed = allowed + 1, "
                      "bytes_out = bytes_out + ? WHERE token_hash = ?",
                      (max(0, int(resp_bytes)), th))
        else:
            d.execute("UPDATE grants SET blocked = blocked + 1 "
                      "WHERE token_hash = ?", (th,))
        d.commit()
    from . import vault
    g = get_grant_by_token_hash(th)
    vault.record("grant_use", {
        "grant_id": g["id"] if g else None, "url": (url or "")[:300],
        "allowed": bool(allowed), "resp_bytes": int(resp_bytes)})


def spend(token: str, resp_bytes: int, resp_body: bytes = b"") -> dict | None:
    """Post-response byte accounting — called from the proxy's response hook
    with the actual response size. Returns the post-settle budget state so
    the proxy can WITHHOLD a response that blew the cap.

    NOTHING ever called this — bytes_out
    stayed 0 forever and the exfil cap (budget_kb) could never trip; a
    borrowed session pulled 1.2 MB through a 2 KB budget in the live
    attack. Updates ONLY the byte counter: uses and the audit record are
    written once at request time.
    settles the in-flight reservation made by evaluate() —
    the estimate is released and the real response size is what counts.
    measured what the AGENT
    RECEIVED, not what the fuse counted: one allowed request delivered the
    FULL 150 KB through a 2 KB budget (mitmproxy calls the response hook
    before the client gets the body, so the body can still be replaced).
    The fuse now trips MID-FLIGHT — over-budget responses are replaced with
    a 403 fuse-blocked body and the thief receives nothing.
     (harm metering): `resp_body` (the REAL body) is scored into harm
    units and accrued against the grant's harm_budget; the returned state
    carries a `harm` block — the proxy withholds a response that pushed
    the grant over it (same mid-flight shape as the byte fuse)."""
    th = _token_hash((token or "").strip())
    _INFLIGHT[th] = max(0, _INFLIGHT[th] - _RESERVE_BYTES)
    d = db.connect()
    with db._LOCK:
        d.execute("UPDATE grants SET bytes_out = bytes_out + ? "
                  "WHERE token_hash = ?",
                  (max(0, int(resp_bytes)), th))
        row = d.execute("SELECT bytes_out, budget_kb FROM grants "
                        "WHERE token_hash = ?", (th,)).fetchone()
        d.commit()
    if not row:
        return None
    budget = (row["budget_kb"] or 0) * 1024
    total = row["bytes_out"] or 0
    over = bool(budget and total > budget)
    out = {"bytes_out": total, "budget_kb": row["budget_kb"], "over": over}
    # harm metering — score the REAL body and accrue. A trip is a
    # signed vault record; the proxy withholds past-budget responses.
    try:
        from . import harm as _harm
        scored = _harm.score_body(resp_body or b"")
        scored["body_sha"] = _harm.body_sha(resp_body or b"")
        out["harm"] = _harm.accrue(th, scored)
    except Exception:
        pass                      # metering must never break traffic
    return out


def note_denied(token: str, url: str):
    note_use(token, False, url)


def spend_ws(token: str, nbytes: int, frame_body: bytes = b"") -> dict | None:
    """WebSocket frames were INVISIBLE to the grant
    fuses. The upgrade request was evaluated once (and paid its 0-byte
    settle), then every frame flowed outside the byte budget and the harm
    meter forever — measured live: 800 KB pushed through a 16 KB budget
    with bytes_out stuck at 0 and uses stuck at 1. An approved grant was
    an unlimited exfil channel over a single upgrade.

    Frames now accrue in BOTH directions against the same byte budget and
    harm meter as HTTP responses. The caller (core.websocket_message)
    DROPS the frame when the returned state is over — the mid-flight,
    fail-closed shape of the  byte fuse. No reservation is possible
    for frames (they are the stream), so the fuse trips on the first frame
    that pushes the grant past the cap."""
    th = _token_hash((token or "").strip())
    d = db.connect()
    with db._LOCK:
        d.execute("UPDATE grants SET bytes_out = bytes_out + ? "
                  "WHERE token_hash = ?",
                  (max(0, int(nbytes)), th))
        row = d.execute("SELECT bytes_out, budget_kb FROM grants "
                        "WHERE token_hash = ?", (th,)).fetchone()
        d.commit()
    if not row:
        return None
    budget = (row["budget_kb"] or 0) * 1024
    total = row["bytes_out"] or 0
    over = bool(budget and total > budget)
    out = {"bytes_out": total, "budget_kb": row["budget_kb"], "over": over}
    try:
        from . import harm as _harm
        scored = _harm.score_body(frame_body or b"")
        scored["body_sha"] = _harm.body_sha(frame_body or b"")
        out["harm"] = _harm.accrue(th, scored)
    except Exception:
        pass                      # metering must never break traffic
    return out


def revoke(gid: int) -> bool:
    d = db.connect()
    with db._LOCK:
        cur = d.execute("UPDATE grants SET revoked = 1 WHERE id = ?",
                        (gid,))
        d.commit()
    if cur.rowcount:
        from . import vault
        vault.record("grant_revoked", {"grant_id": gid})
    return cur.rowcount > 0


def list_grants() -> list:
    """Never returns tokens or cookie values — names only."""
    rows = db.connect().execute(
        "SELECT id, name, host, port, path_prefix, methods, rate_min, "
        "budget_kb, max_uses, uses, bytes_out, allowed, blocked, created, "
        "expires, revoked, cookie_enc, harm_budget, harm_out FROM grants "
        "ORDER BY id DESC").fetchall()
    out = []
    for r in rows:
        g = dict(r)
        try:
            g["methods"] = json.loads(g["methods"] or "[]")
        except (ValueError, TypeError):
            g["methods"] = []
        try:
            cookie = decrypt_secret(g.pop("cookie_enc") or "")
            g["cookie_names"] = _cookie_names(cookie)
        except ValueError:
            g["cookie_names"] = ["<unreadable>"]
        g["expired"] = bool(g["expires"]) and time.time() > g["expires"]
        out.append(g)
    return out


def enforce_on_flow(flow, core) -> bool:
    """Proxy-side enforcement for requests carrying MPX-Grant.

    Returns True if the flow was handled by the firewall (caller must not
    process it further). Allowed requests get the grant's cookies injected
    (and the header stripped so upstreams never see the token); denied ones
    get a 403 response with the reason and never reach the target.
    """
    from mitmproxy import http as mhttp
    token = flow.request.headers.get(GRANT_HEADER, "")
    if not token:
        return False
    url = flow.request.pretty_url
    decision = evaluate(token, flow.request.method, url)
    if decision["allowed"]:
        # grant cookies win over whatever the agent attached — it holds none
        existing = flow.request.headers.get("Cookie", "")
        merged = _merge_cookies(existing, decision["cookie"])
        flow.request.headers["Cookie"] = merged
        flow.request.headers.pop(GRANT_HEADER, None)
        # remember WHICH grant drove this flow so the response
        # hook can pay the byte budget — the exfil fuse is wired end-to-end.
        try:
            flow.metadata["mpx_grant_token"] = token
        except Exception:
            pass
        note_use(token, True, url)
        core.broadcast({"type": "grant_use",
                        "id": decision["grant"]["id"], "allowed": True})
        return False                       # let the request proceed
    flow.request.headers.pop(GRANT_HEADER, None)
    flow.response = mhttp.Response.make(
        403,
        json.dumps({"blocked_by": "myproxy agent firewall",
                    "reason": decision["reason"]}).encode(),
        {"content-type": "application/json"})
    note_denied(token, url)
    core.broadcast({"type": "grant_use",
                    "id": (decision["grant"] or {}).get("id"),
                    "allowed": False, "reason": decision["reason"]})
    return True


def _merge_cookies(existing: str, granted: str) -> str:
    jar: dict[str, str] = {}
    for pair in (existing or "").split(";"):
        n, _, v = pair.partition("=")
        if n.strip():
            jar[n.strip()] = v.strip()
    for pair in (granted or "").split(";"):
        n, _, v = pair.partition("=")
        if n.strip():
            jar[n.strip()] = v.strip()     # granted session wins
    #  (, last line of defence): whatever reached this point, a pair
    # with control bytes can never become a header value — drop it here.
    jar = {n: v for n, v in jar.items() if _cookie_safe(f"{n}={v}")}
    return "; ".join(f"{n}={v}" for n, v in jar.items())
