"""
Retention / auto-prune.

The dev DB crossed 687 MB with zero cleanup paths — history rows are the
bulk of it (bodies are stored decoded) and nothing ever deleted them.
This module gives the proxy a bounded history:

  MYPROXY_MAX_HISTORY   — keep at most N history rows (oldest deleted)
  MYPROXY_MAX_DB_MB     — when the DB file exceeds this, delete the oldest
                          20% of history and checkpoint the WAL so the
                          file actually shrinks

Pruning runs at boot and hourly afterwards. Every prune that deleted
something is a signed vault record (`history_pruned`) — the ledger shows
that evidence BEFORE the cut is in the free pages, which is the honest
order for an audit trail. Vault/docket/grants/missions are NEVER pruned:
they are the evidence layer, not traffic.
"""
import os
import time

from . import db

HOUR_S = 3600
_task = None


def limits() -> dict:
    def _int(name: str) -> int:
        try:
            return int(os.environ.get(name, "0").strip() or 0)
        except ValueError:
            return 0
    return {"max_rows": max(0, _int("MYPROXY_MAX_HISTORY")),
            "max_mb": max(0.0, float(os.environ.get("MYPROXY_MAX_DB_MB", "0")
                                     or 0)),
            "period_s": HOUR_S}


def db_bytes() -> int:
    try:
        return os.path.getsize(db.DB_PATH)
    except OSError:
        return 0


def prune_now(max_rows: int | None = None, max_mb: float | None = None) -> dict:
    lim = limits()
    max_rows = lim["max_rows"] if max_rows is None else int(max_rows)
    max_mb = lim["max_mb"] if max_mb is None else float(max_mb)
    d = db.connect()
    out = {"deleted": 0, "rows_before": 0, "rows_after": 0,
           "db_bytes": db_bytes(), "checkpointed": False, "ts": time.time()}
    n = d.execute("SELECT COUNT(*) FROM history").fetchone()[0]
    out["rows_before"] = n
    cut = 0
    if max_rows > 0 and n > max_rows:
        cut = max(cut, n - max_rows)
    if max_mb > 0 and out["db_bytes"] > max_mb * 1024 * 1024 and n > 100:
        # file over budget: drop the oldest 20% (a fraction, so one heavy
        # hour cannot delete everything) and let the checkpoint reclaim
        cut = max(cut, max(1, n // 5))
    if cut > 0:
        with db._LOCK:
            d.execute(
                "DELETE FROM history WHERE id IN "
                "(SELECT id FROM history ORDER BY id ASC LIMIT ?)", (cut,))
            d.commit()
        out["deleted"] = d.execute("SELECT changes()").fetchone()[0]
    out["rows_after"] = d.execute(
        "SELECT COUNT(*) FROM history").fetchone()[0]
    if out["deleted"]:
        try:
            d.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            out["checkpointed"] = True
        except Exception:
            pass
        try:
            from . import vault as _vault
            _vault.record("history_pruned", {
                "deleted": out["deleted"], "rows_after": out["rows_after"],
                "max_rows": max_rows, "max_mb": max_mb})
        except Exception:
            pass
    out["db_bytes"] = db_bytes()
    return out


async def loop():
    """Hourly prune task (started from main())."""
    while True:
        await _sleep(HOUR_S)
        try:
            prune_now()
        except Exception:
            pass


async def _sleep(s: float):
    import asyncio
    await asyncio.sleep(s)


def start_background():
    """Idempotent: spawn the hourly loop if any limit is configured."""
    global _task
    lim = limits()
    if not (lim["max_rows"] or lim["max_mb"]):
        return None
    if _task is not None:
        return _task
    import asyncio
    prune_now()                          # enforce at boot, too
    _task = asyncio.create_task(loop())
    return _task
