"""
Retest mode — the remediation round-trip Burp Pro never shipped.

Workflow:
  1. You finish round one and report the findings.
  2. Click "Mark baseline" — every issue currently in the DB is fingerprinted
     (severity + title + host) and stored.
  3. The customer ships patches. You re-test (re-run scans, re-surf the app).
  4. Click "Retest diff" — issues are fingerprinted again and compared:
       NEW       → fingerprint not in the baseline (regression or fresh find)
       FIXED     → baseline fingerprint no longer present (tell the customer)
       UNCHANGED → still there (escalate)

Fingerprints are sha1(severity|title|host) — stable across sessions, immune
to history-id churn, and readable in the report.
"""
import hashlib
import time

from . import db

KEY = "retest_baseline"


def fingerprint(sev: str, title: str, host: str) -> str:
    raw = f"{(sev or '').lower()}|{(title or '').lower()}|{(host or '').lower()}"
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


def current_fps() -> dict:
    """{fingerprint: {severity,title,host,url,history_id}} of live issues."""
    rows = db.connect().execute(
        """SELECT i.severity, i.title, h.host, h.url, i.history_id
           FROM issues i JOIN history h ON h.id = i.history_id""").fetchall()
    out = {}
    for r in rows:
        fp = fingerprint(r["severity"], r["title"], r["host"])
        out.setdefault(fp, {"severity": r["severity"], "title": r["title"],
                            "host": r["host"], "url": r["url"],
                            "history_id": r["history_id"], "count": 0})
        out[fp]["count"] += 1
    return out


def mark_baseline() -> dict:
    fps = current_fps()
    db.set_setting(KEY, _pack(fps))
    return {"marked": time.time(), "issues": len(fps)}


def _pack(fps: dict) -> str:
    import json
    return json.dumps({"ts": time.time(), "fps": fps})


def _unpack(raw: str) -> dict:
    import json
    try:
        d = json.loads(raw)
        return d if isinstance(d, dict) and "fps" in d else {"ts": 0, "fps": {}}
    except Exception:
        return {"ts": 0, "fps": {}}


def baseline_info() -> dict:
    d = _unpack(db.get_setting(KEY, ""))
    # a baseline with 0 issues is still a baseline (marked today) — report it
    return {"exists": bool(d.get("ts")) or bool(d["fps"]),
            "empty": not d["fps"],
            "marked": d.get("ts", 0),
            "issues": len(d["fps"])}


def diff() -> dict:
    """Compare live issues against the stored baseline."""
    packed = _unpack(db.get_setting(KEY, ""))
    base = packed["fps"]
    marked = bool(packed.get("ts"))          # a marked baseline counts even
    now = current_fps()                      # when it recorded zero issues
    new = [v for k, v in now.items() if k not in base]
    fixed = [v for k, v in base.items() if k not in now]
    unchanged = sum(1 for k in now if k in base)
    return {"baseline_issues": len(base), "current_issues": len(now),
            "new": new, "fixed": fixed, "unchanged": unchanged,
            "has_baseline": marked or bool(base)}


def clear_baseline() -> dict:
    db.set_setting(KEY, "")
    return {"ok": True}
