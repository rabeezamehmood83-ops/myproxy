"""
The Docket — every finding gets a LIFE, not just a row.

Burp's issue list is a graveyard: findings land, age, and nobody can say
which ones were confirmed, which were shipped to the developer, which were
fixed, and which came back. The docket is the missing workflow layer:

    open → confirmed → exported → fixed → re-verified
                    ↘ denied        ↘ regressed

Each finding is a unit keyed by the retest fingerprint (sha1 of
severity|title|host — stable across sessions and history-id churn). Every
transition writes an Evidence Vault record, so the trail is tamper-evident:
"we found it, we confirmed it, we shipped it, it passed re-test" becomes a
chain of signed facts instead of memory.

verify_now() closes the loop INSIDE the tool: it replays the recorded
request against the target (locked — see safe.py), compares the live
response against the recorded vulnerable signature, and writes a signed
verification record. This is the CI-watchdog capability available by hand
before you ever export anything.
"""
import hashlib
import json
import time
from urllib.parse import urlsplit

from . import db, safe, vault
from .retest import fingerprint

STATES = ("open", "confirmed", "denied", "exported", "fixed",
          "re-verified", "regressed")
# which states a transition may legally move FROM → TO
TRANSITIONS = {
    "open": {"confirmed", "denied", "exported"},
    "confirmed": {"exported", "denied", "fixed", "re-verified", "regressed"},
    "exported": {"fixed", "re-verified", "regressed", "confirmed"},
    "fixed": {"re-verified", "regressed", "confirmed"},
    "re-verified": {"regressed", "fixed", "exported", "confirmed"},
    "regressed": {"exported", "re-verified", "fixed"},
    "denied": {"confirmed"},
}


class DocketError(ValueError):
    pass


def ensure_entry(severity: str, title: str, host: str) -> tuple[str, bool]:
    """Insert (or refresh) the docket unit for a finding. Returns
    (fingerprint, created)."""
    fp = fingerprint(severity, title, host)
    d = db.connect()
    with db._LOCK:
        row = d.execute("SELECT fp FROM docket WHERE fp = ?", (fp,)).fetchone()
        if row:
            return fp, False
        d.execute("INSERT INTO docket (fp, severity, title, host, state, "
                  "note, ts) VALUES (?,?,?,?,?,?,?)",
                  (fp, severity, title, host, "open", "", time.time()))
        d.commit()
    from . import scoreboard
    scoreboard.bump(title, host, "raised")
    vault.record("finding", {"fp": fp, "severity": severity, "title": title,
                             "host": host})
    return fp, True


def entries() -> list:
    d = db.connect()
    rows = d.execute(
        """SELECT d.fp, d.severity, d.title, d.host, d.state, d.note, d.ts,
                  (SELECT status FROM verifications v WHERE v.fp = d.fp
                   ORDER BY v.id DESC LIMIT 1) AS last_v_status,
                  (SELECT ts FROM verifications v WHERE v.fp = d.fp
                   ORDER BY v.id DESC LIMIT 1) AS last_v_ts
           FROM docket d
           ORDER BY CASE d.state WHEN 'regressed' THEN 0
                                 WHEN 'open' THEN 1
                                 WHEN 'confirmed' THEN 2
                                 WHEN 'exported' THEN 3
                                 WHEN 'fixed' THEN 4
                                 WHEN 're-verified' THEN 5
                                 ELSE 6 END, d.ts DESC""").fetchall()
    out = []
    for r in rows:
        e = dict(r)
        samples = samples_for(e["fp"])
        e["sample_url"] = samples[0]["url"] if samples else ""
        e["sample_history_id"] = samples[0]["history_id"] if samples else None
        e["occurrences"] = len(samples)
        out.append(e)
    return out


def get(fp: str) -> dict | None:
    row = db.connect().execute("SELECT * FROM docket WHERE fp = ?",
                               (fp,)).fetchone()
    return dict(row) if row else None


def samples_for(fp: str) -> list:
    """Every live issue row behind this fingerprint, joined with its recorded
    interaction (this is what exports and verify_now replay)."""
    entry = get(fp)
    if not entry:
        return []
    rows = db.connect().execute(
        """SELECT i.history_id, i.severity, i.title, i.detail,
                  h.url, h.method, h.status, h.mime, h.length,
                  h.req_headers, h.req_body, h.resp_headers, h.resp_body, h.ts
           FROM issues i JOIN history h ON h.id = i.history_id
           WHERE i.severity = ? AND i.title = ? AND h.host = ?
           ORDER BY i.history_id DESC LIMIT 50""",
        (entry["severity"], entry["title"], entry["host"])).fetchall()
    out = []
    for r in rows:
        s = dict(r)
        body = s.pop("resp_body") or b""
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        # the vulnerable signature: status + body hash — exports assert this
        # response GONE, verify_now asserts it CHANGED
        s["resp_sha"] = hashlib.sha256(body).hexdigest()[:32]
        out.append(s)
    return out


def set_state(fp: str, state: str, note: str = "") -> dict:
    if state not in STATES:
        raise DocketError(f"unknown state {state!r} — one of {STATES}")
    e = get(fp)
    if not e:
        raise DocketError("unknown fingerprint")
    if state != e["state"] and state not in TRANSITIONS.get(e["state"], set()):
        raise DocketError(f"illegal transition {e['state']} → {state}")
    d = db.connect()
    with db._LOCK:
        d.execute("UPDATE docket SET state = ?, note = ?, ts = ? WHERE fp = ?",
                  (state, (note or "")[:500], time.time(), fp))
        d.commit()
    vault.record("finding_state", {"fp": fp, "from": e["state"],
                                   "to": state, "note": (note or "")[:500]})
    return get(fp)


def confirm(fp: str) -> dict:
    from . import scoreboard
    e = get(fp)
    out = set_state(fp, "confirmed")
    scoreboard.bump(e["title"], e["host"], "confirmed")
    return out


def deny(fp: str) -> dict:
    from . import scoreboard
    e = get(fp)
    out = set_state(fp, "denied")
    scoreboard.bump(e["title"], e["host"], "denied")
    return out


def verification_history(fp: str) -> list:
    rows = db.connect().execute(
        "SELECT status, reason, sig, rec_hash, tool, ts FROM verifications "
        "WHERE fp = ? ORDER BY id DESC LIMIT 100", (fp,)).fetchall()
    return [dict(r) for r in rows]


async def verify_now(fp: str, through_proxy: str | None = None) -> dict:
    """Replay the sample request and write a SIGNED verification record.

    Double target lock (safe by construction):
      1. the fingerprint's own host (captured traffic — never a typo target),
      2. the current scope at verify time.
    """
    from . import repeater
    e = get(fp)
    if not e:
        raise DocketError("unknown fingerprint")
    samples = samples_for(fp)
    if not samples:
        raise DocketError("no recorded interaction behind this fingerprint — "
                          "the history row may have been deleted")
    s = samples[0]
    url = s["url"]
    sp = urlsplit(url)
    safe.guard(url, {e["host"]})
    if not safe.in_scope_url(url):
        raise safe.SafeViolation(f"{url} is outside the current scope — "
                                 "widen scope to re-verify")

    # rebuild a raw request from the stored one, credentials stripped
    headers = _strip_credentials(s["req_headers"] or "")
    raw = _raw_from_sample(s["method"], url, headers, s.get("req_body") or b"")
    # replay over the RECORDED scheme. The old hardcoded
    # "https" turned an HTTP capture's verify into a TLS-to-plain-port error
    # → status 0 → "response changed" → a signed FALSE GREEN.
    scheme = sp.scheme or "https"
    res = await repeater.send(raw, scheme=scheme, through_proxy=through_proxy)
    live_sha = None
    status = res.get("status", 0)
    if not status:
        # a transport error is INCONCLUSIVE — never a
        # pass. The old code signed "response changed (live 0/error)" and
        # flipped the finding to re-verified on an unfixed bug.
        verdict = {
            "fp": fp,
            "status": "skip",
            "reason": (f"inconclusive: target unreachable over {scheme} "
                       f"(transport error) — a dead wire never verifies "
                       f"anything; fix connectivity and re-run"),
            "sig": "0/-",
            "rec_hash": s["resp_sha"],
            "tool": "myproxy.verify_now",
        }
        _write_verification(verdict)
        return verdict                      # NO state transition on a skip
    if status:
        body = (res.get("response") or "").partition("\n\n")[2]
        live_sha = hashlib.sha256(body.encode("utf-8", "replace")
                                  ).hexdigest()[:32]
    vuln_sha = s["resp_sha"]
    still_vulnerable = (status == s["status"] and live_sha == vuln_sha)
    verdict = {
        "fp": fp,
        "status": "fail" if still_vulnerable else "pass",
        "reason": ("vulnerable signature reproduced (status + body hash) "
                   "— finding still live" if still_vulnerable
                   else f"response changed since capture "
                        f"(live {status}/{(live_sha or 'error')[:12]}, "
                        f"was {s['status']}/{vuln_sha[:12]})"),
        "sig": f"{status}/{live_sha or '-'}",
        "rec_hash": vuln_sha,
        "tool": "myproxy.verify_now",
    }
    _write_verification(verdict)
    if still_vulnerable:
        if e["state"] in ("fixed", "re-verified"):
            set_state(fp, "regressed", "automated re-check reproduced it")
    else:
        if e["state"] in ("confirmed", "exported", "fixed", "regressed"):
            set_state(fp, "re-verified", "automated re-check: changed")
    return verdict


def import_external(fp: str, status: str, reason: str,
                    sig: str = "", rec_hash: str = "") -> dict:
    """Record a verdict produced OUTSIDE this machine (the exported bundle's
    verify.py can POST its results back). Marked tool='external' so it can
    never be confused with a locally replayed verification."""
    if status not in ("pass", "fail"):
        raise DocketError("status must be pass or fail")
    e = get(fp)
    if not e:
        raise DocketError("unknown fingerprint")
    _write_verification({"fp": fp, "status": status,
                         "reason": (reason or "")[:500],
                         "sig": sig[:64], "rec_hash": rec_hash[:64],
                         "tool": "external"})
    if status == "pass" and e["state"] in ("confirmed", "exported", "fixed"):
        set_state(fp, "re-verified", "external verification reported pass")
    if status == "fail" and e["state"] in ("fixed", "re-verified"):
        set_state(fp, "regressed", "external verification reported fail")
    return get(fp)


def _write_verification(v: dict):
    d = db.connect()
    with db._LOCK:
        d.execute("INSERT INTO verifications (fp, status, reason, sig, "
                  "rec_hash, tool, ts) VALUES (?,?,?,?,?,?,?)",
                  (v["fp"], v["status"], v["reason"], v["sig"],
                   v["rec_hash"], v["tool"], time.time()))
        d.commit()
    vault.record("verification", v)


def _strip_credentials(headers: str) -> str:
    """Exports and re-verifies never carry the tester's session by accident:
    Cookie/Authorization go out unless explicitly re-attached.
    match by parsed header NAME, not line prefix —
    "cookie : x", "PROXY-AUTHORIZATION: …" and "MPX-Grant: …" are caught."""
    drop = {"cookie", "authorization", "proxy-authorization", "mpx-grant",
            "mpx-token", "x-api-key"}
    out = []
    for line in (headers or "").split("\n"):
        name = line.split(":", 1)[0].strip().lower()
        if name and name in drop:
            continue
        out.append(line)
    return "\n".join(out)


def _raw_from_sample(method: str, url: str, headers: str, body: bytes) -> str:
    from urllib.parse import urlsplit
    sp = urlsplit(url)
    path = sp.path or "/"
    if sp.query:
        path += f"?{sp.query}"
    lines = [f"{method} {path} HTTP/1.1", f"Host: {sp.netloc}"]
    # filter by parsed header NAME — the old startswith() let quirks
    # like "Host : x" (space before the colon) through, producing a raw
    # request with two Host headers (same class as red-team L2).
    skip = {"host", "content-length", "connection"}
    lines += [ln for ln in headers.split("\n")
              if ln.strip() and ln.split(":", 1)[0].strip().lower() not in skip]
    text = "\n".join(lines)
    if body:
        text += "\n\n" + (body.decode("utf-8", "replace")
                          if isinstance(body, (bytes, bytearray)) else body)
    return text + "\n"
