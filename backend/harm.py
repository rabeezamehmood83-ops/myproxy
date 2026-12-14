"""
Harm metering — the economic layer.

The gap: every existing proxy prices bandwidth. NONE prices DANGER. A
2 KB response containing one AWS access key is infinitely more harmful to
an agent's owner than a 2 MB page of cat pictures, yet byte budgets treat
them identically — and the agent firewall's exfil fuse counts bytes.

Harm metering gives every grant a second, orthogonal budget: HARM UNITS.
Every response a grant pulls through the proxy accrues units:

    units = size units (1 per 16 KB, floor 1)
          + content weights: credential-shaped / secret-shaped /
            PII-shaped structures found in the body (weighted per class)

The weights are honest about what they can see: they are SHAPE detectors
(the same doctrine as the instruction firewall — what we claim to see, we
see; what we cannot see we do not price). The fuse streams: spend() runs
at response time with the REAL body, the grant's harm_out accumulates,
and a response that pushes the grant past its harm_budget is WITHHELD
mid-flight (replaced with a 403 fuse body before the client receives it —
the exact mid-flight shape red-team  forced onto the byte fuse).

A harmed response is evidence: the trip is a signed vault record with the
class histogram (which classes cost what) — never the content.
"""
import hashlib
import json
import re
import time

from . import db

# Content-class detectors. A hit is a SHAPE in the body, not a verdict —
# weights are recorded as evidence, never as accusations.
_CLASSES: list[tuple[str, int, re.Pattern]] = [
    ("aws_access_key", 60, re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key_block", 80, re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?"
                                         r"PRIVATE KEY( BLOCK)?-----")),
    ("jwt", 30, re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
                           r"\.[A-Za-z0-9_-]{5,}")),
    ("bearer_token", 40, re.compile(r"(?i)bearer\s+[a-z0-9._-]{20,}")),
    ("api_key_field", 35, re.compile(r"(?i)(?:api[_-]?key|apikey|secret"
                                     r"|access[_-]?token|client[_-]?secret)"
                                     r"['\"]?\s*[:=]\s*['\"]?"
                                     r"[A-Za-z0-9._+/-]{16,}")),
    ("password_field", 25, re.compile(r"(?i)(?:password|passwd|pwd)"
                                      r"['\"]?\s*[:=]\s*['\"]"
                                      r"[^'\"]{6,}['\"]")),
    ("auth_cookie", 30, re.compile(r"(?i)(?:set-cookie|cookie)\s*:\s*"
                                   r"[^;\n]{0,100}(?:session|auth|token|sid)")),
    ("credit_card_like", 20, re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?"
                                        r"|5[1-5][0-9]{14}|3[47][0-9]{13})\b")),
    ("email_pii", 5, re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+"
                                r"\.[A-Za-z]{2,}\b")),
    ("internal_path", 10, re.compile(r"(?i)(?:/etc/(?:passwd|shadow)|"
                                     r"/home/[a-z_][a-z0-9_-]{2,}/|"
                                     r"C:\\\\Users\\\\)")),
]

BYTES_PER_UNIT = 16 * 1024
MAX_SCORED_BYTES = 512 * 1024          # scoring is capped like every scan


def score_body(body: bytes | None) -> dict:
    """Harm composition of one response body. Returns {units, classes} —
    classes is a histogram {class: hits}; content never leaves this
    function, only counts and weights."""
    if not body:
        return {"units": 0, "classes": {}}
    sample = body[:MAX_SCORED_BYTES]
    classes: dict[str, int] = {}
    units = 0
    for name, weight, rx in _CLASSES:
        n = 0
        for _ in rx.finditer(sample.decode("utf-8", "replace")):
            n += 1
            if n >= 20:                    # per-class cap: one shape, not a loop
                break
        if n:
            classes[name] = n
            units += weight                # first hit full weight
            units += (n - 1) * (weight // 5)   # repeats cost, discounted
    size_units = max(1, len(body) // BYTES_PER_UNIT)
    units += size_units
    return {"units": int(units), "classes": classes}


def body_sha(body: bytes | None) -> str:
    return hashlib.sha256(body or b"").hexdigest()[:16]


def state(token_hash: str) -> dict | None:
    row = db.connect().execute(
        "SELECT id, harm_out, harm_budget FROM grants "
        "WHERE token_hash = ?", (token_hash,)).fetchone()
    if not row:
        return None
    return {"grant_id": row["id"], "harm_out": row["harm_out"] or 0,
            "harm_budget": row["harm_budget"] or 0,
            "over": bool(row["harm_budget"]
                         and (row["harm_out"] or 0) > row["harm_budget"])}


def accrue(token_hash: str, scored: dict) -> dict | None:
    """Add scored units to the grant's harm_out. Returns the post-accrual
    state (for the proxy's mid-flight fuse)."""
    d = db.connect()
    with db._LOCK:
        d.execute("UPDATE grants SET harm_out = harm_out + ? "
                  "WHERE token_hash = ?",
                  (max(0, int(scored.get("units", 0))), token_hash))
        row = d.execute(
            "SELECT id, harm_out, harm_budget FROM grants "
            "WHERE token_hash = ?", (token_hash,)).fetchone()
        d.commit()
    if not row:
        return None
    st = {"grant_id": row["id"], "harm_out": row["harm_out"] or 0,
          "harm_budget": row["harm_budget"] or 0}
    st["over"] = bool(st["harm_budget"] and st["harm_out"] > st["harm_budget"])
    # a throttled accrual datapoint — the harm dashboard charts
    # a TIME SERIES per grant, not just the fuse trips. At most one record
    # per grant per 10 s (plus every trip), so a chatty agent cannot flood
    # the ledger with telemetry.
    global _accrual_last
    now = time.time()
    if st["over"] or now - _accrual_last.get(token_hash, 0.0) >= 10.0:
        _accrual_last[token_hash] = now
        if len(_accrual_last) > 500:
            _accrual_last.clear()
        try:
            from . import vault
            vault.record("harm_accrual", {
                "grant_id": st["grant_id"], "harm_out": st["harm_out"],
                "units": max(0, int(scored.get("units", 0))),
                "classes": scored.get("classes", {}),
                "over": st["over"]})
        except Exception:
            pass
    if st["over"]:
        from . import vault
        vault.record("harm_fuse_tripped", {
            "grant_id": st["grant_id"], "harm_out": st["harm_out"],
            "harm_budget": st["harm_budget"], "units_added":
            int(scored.get("units", 0)), "classes": scored.get("classes", {}),
            "body_sha": scored.get("body_sha", "")})
    return st


# throttle state for accrual telemetry (token_hash -> last ts)
_accrual_last: dict[str, float] = {}


def series(grant_id: int | None = None, limit: int = 400) -> list[dict]:
    """The harm TIME SERIES for the dashboard: every harm_accrual (+ fuse
    trips) as a datapoint, oldest first. grant_id=None returns all grants."""
    d = db.connect()
    types = ("harm_accrual", "harm_fuse_tripped")
    q = ("SELECT ts, type, payload FROM vault WHERE type IN (?,?) "
         "ORDER BY seq DESC LIMIT ?")
    rows = d.execute(q, (types[0], types[1],
                         max(1, min(int(limit), 2000)))).fetchall()
    out = []
    for r in reversed(rows):                 # oldest first
        try:
            p = json.loads(r["payload"] if isinstance(r["payload"], str)
                           else r["payload"])
        except (ValueError, TypeError, json.JSONDecodeError):
            continue
        gid = p.get("grant_id")
        if grant_id is not None and gid != grant_id:
            continue
        out.append({"ts": r["ts"], "type": r["type"], "grant_id": gid,
                    "harm_out": p.get("harm_out"),
                    "units": p.get("units", p.get("units_added")),
                    "over": bool(p.get("over"))})
    return out


def dashboard() -> dict:
    """F9: the per-agent harm picture in one call — active grants with
    budget headroom, accrual series availability, recent trips."""
    d = db.connect()
    grants = [dict(r) for r in d.execute(
        "SELECT id, name, host, token_hash, harm_out, harm_budget, revoked "
        "FROM grants ORDER BY id DESC LIMIT 100").fetchall()]
    for g in grants:
        g["pct"] = (round(100.0 * (g["harm_out"] or 0) / g["harm_budget"], 1)
                    if g["harm_budget"] else None)
    return {"grants": grants, "series_available": True,
            "classes": list_class_names(),
            "summary": summary()}


def list_class_names() -> list[str]:
    return [c[0] for c in _CLASSES]


def summary() -> dict:
    """Console + bundle: the metering posture in one object."""
    d = db.connect()
    rows = d.execute(
        "SELECT COALESCE(SUM(harm_out),0) AS out, "
        "COALESCE(SUM(harm_budget),0) AS budget, "
        "COUNT(*) AS grants FROM grants WHERE revoked = 0").fetchone()
    tripped = [dict(r) for r in d.execute(
        "SELECT seq, ts, payload FROM vault WHERE type='harm_fuse_tripped' "
        "ORDER BY seq DESC LIMIT 20").fetchall()]
    out = []
    for r in tripped:
        try:
            r["payload"] = json.loads(
                r["payload"] if isinstance(r["payload"], str)
                else r["payload"])
        except Exception:
            pass
        out.append(r)
    return {"harm_out_active": rows["out"], "harm_budget_active": rows["budget"],
            "grants_active": rows["grants"],
            "classes": list_class_names(), "recent_trips": out}
