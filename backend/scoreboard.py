"""
Precision Scoreboard — the tool learns from YOU.

Every rule that raises findings gets three counters per host: raised,
confirmed, denied. precision = confirmed / (confirmed + denied).

This is the "Teaches" pillar made measurable: after a field day you can see
at a glance which detectors earn their noise on YOUR targets and which are
just background radiation — instead of trusting a vendor's marketing
severity. It also disciplines the tool itself: a rule with 0% precision on
every host you test is a rule the UI should warn you about.
"""
import time

from . import db


def bump(rule: str, host: str, kind: str):
    """kind ∈ {raised, confirmed, denied} — idempotent upsert."""
    if kind not in ("raised", "confirmed", "denied"):
        raise ValueError(f"bad scoreboard kind: {kind!r}")
    rule = (rule or "")[:200]
    host = (host or "").lower()[:200]
    d = db.connect()
    with db._LOCK:
        d.execute(
            f"""INSERT INTO scoreboard (rule, host, {kind}, last_ts)
                VALUES (?,?,1,?)
                ON CONFLICT(rule, host) DO UPDATE SET
                    {kind} = {kind} + 1, last_ts = excluded.last_ts""",
            (rule, host, time.time()))
        d.commit()


def rows() -> list:
    d = db.connect()
    r = d.execute("SELECT rule, host, raised, confirmed, denied, last_ts "
                  "FROM scoreboard ORDER BY confirmed DESC, raised DESC"
                  ).fetchall()
    out = []
    for x in r:
        row = dict(x)
        judged = row["confirmed"] + row["denied"]
        row["precision"] = round(row["confirmed"] / judged, 3) if judged else None
        out.append(row)
    return out


def reset():
    d = db.connect()
    with db._LOCK:
        d.execute("DELETE FROM scoreboard")
        d.commit()
